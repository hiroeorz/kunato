//! Bounded JWT header, claim-shape, and algorithm-confusion inspection.
//!
//! Explicit algorithm and claim pinning (`limits.jwt.allowed_algorithms`,
//! `require_exp`, `allowed_issuers`, `allowed_audiences`) remains opt-in
//! because accepted issuers and signing policies are application-specific.
//!
//! Two structural protections run by default (unless disabled individually or
//! via `limits.jwt.enabled: false`):
//! 1. **Scalar identity-claim validation**: rejects JWTs whose standard scalar
//!    claims (`sub`, `iss`, `jti`, `exp`, `nbf`, `iat`, `auth_time`) or
//!    singular identity/attribute claims (`id`, `user_id`, `email`, `role`,
//!    etc., including nested objects such as `data.id`) carry JSON arrays or
//!    objects (for example Sequelize `WHERE UserId IN (...)` array gadgets or
//!    NoSQL `$ne` operator objects).
//! 2. **Origin-observed algorithm-confusion detection**: caches public keys
//!    (PEM blocks and RSA JWKS) served by each upstream origin to detect
//!    symmetric HMAC (`HS256`/`HS384`/`HS512`) JWTs signed with an origin
//!    public key via exact `aws-lc-rs` HMAC verification, and rejects
//!    asymmetric-to-symmetric algorithm downgrades when an origin has been
//!    observed issuing asymmetric JWTs (`RS*`/`PS*`/`ES*`/`EdDSA`) without
//!    issuing symmetric HMAC JWTs.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use http::{HeaderMap, StatusCode};

use crate::config::Jwt;

const MAX_TOKEN_BYTES: usize = 8192;
const MAX_HEADER_BYTES: usize = 1024;
/// Upper bound for decoding and inspecting a JWT header under default-only
/// guards (for example legitimate tokens carrying an `x5c` certificate chain).
/// Confirmed JWT headers larger than this bound fail closed instead of
/// bypassing algorithm-confusion and claim-type inspection.
const MAX_DEFAULT_HEADER_INSPECT_BYTES: usize = 4096;
/// Bounded prefix of a base64url header or payload decoded when classifying an
/// oversized or non-`eyJ`-prefixed candidate without allocating on giant inputs.
const MAX_PREFIX_B64_BYTES: usize = 256;
/// Nesting inspected in a JWT header or payload. A legitimate header/payload
/// is shallow; deeper values are rejected before serde_json's recursion limit
/// can turn the parse failure into an opaque token.
const MAX_HEADER_DEPTH: usize = 16;
const MAX_PAYLOAD_DEPTH: usize = 16;
const MAX_CLAIM_NODES: usize = 2048;

const MAX_OBSERVED_ORIGINS: usize = 64;
const MAX_PUBLIC_KEY_BYTES: usize = 4096;
const MAX_HMAC_CANDIDATES_PER_ORIGIN: usize = 48;
pub const RESPONSE_OBSERVE_LIMIT_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_OBSERVE_BYTES: usize = RESPONSE_OBSERVE_LIMIT_BYTES;
const MAX_KEYS_PER_RESPONSE: usize = 8;
const MAX_JSON_STRINGS_PER_RESPONSE: usize = 256;
const MAX_REQUEST_TOKENS_FOR_REFLECTION: usize = 32;
const MAX_ORIGIN_KEY_BYTES: usize = 256;

/// Bounded, process-scoped observer that learns each upstream origin's
/// published public keys and issued JWT algorithm families from 2xx responses.
#[derive(Default)]
pub struct JwtOriginObserver {
    origins: Mutex<HashMap<String, OriginJwtState>>,
}

#[derive(Debug)]
struct OriginJwtState {
    hmac_candidates: Vec<Vec<u8>>,
    issued_asymmetric: bool,
    issued_symmetric: bool,
    last_seen: Instant,
}

impl OriginJwtState {
    fn new() -> Self {
        Self {
            hmac_candidates: Vec::new(),
            issued_asymmetric: false,
            issued_symmetric: false,
            last_seen: Instant::now(),
        }
    }

    fn add_candidate(&mut self, candidate: Vec<u8>) {
        if candidate.is_empty()
            || candidate.len() > MAX_PUBLIC_KEY_BYTES
            || self.hmac_candidates.len() >= MAX_HMAC_CANDIDATES_PER_ORIGIN
        {
            return;
        }
        if !self
            .hmac_candidates
            .iter()
            .any(|existing| existing == &candidate)
        {
            self.hmac_candidates.push(candidate);
        }
    }
}

/// Derive a bounded per-origin cache key from the configured upstream base URL
/// and the request's normalized `Host` header.
pub fn origin_key(upstream: &str, headers: &HeaderMap) -> String {
    let host = headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut key = if host.is_empty() {
        upstream.to_ascii_lowercase()
    } else {
        format!("{upstream}|{host}")
    };
    if key.len() > MAX_ORIGIN_KEY_BYTES {
        key.truncate(MAX_ORIGIN_KEY_BYTES);
    }
    key
}

/// Whether an upstream 2xx response without response-phase rules should tap
/// up to [`RESPONSE_OBSERVE_LIMIT_BYTES`] of streamed body bytes asynchronously
/// to observe origin public keys or issued JWTs without delaying headers.
pub fn should_tap_response_body_for_observation(status: StatusCode, headers: &HeaderMap) -> bool {
    if !status.is_success() || headers.contains_key(http::header::CONTENT_ENCODING) {
        return false;
    }
    let media = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !(media == "text/event-stream"
        || media.starts_with("image/")
        || media.starts_with("video/")
        || media.starts_with("audio/")
        || media.starts_with("font/")
        || media.starts_with("multipart/"))
}

/// Collect compact JWT tokens present in the client request so a subsequent
/// response body tap can ignore echoed-back tokens without retaining the whole
/// request.
pub fn collect_request_tokens_for_reflection(
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
) -> HashSet<String> {
    collect_request_tokens(headers, query, body)
}

impl JwtOriginObserver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe an upstream response's headers (and optional decoded body prefix)
    /// to learn published public keys and issued JWT algorithms. Client-supplied
    /// tokens echoed back by the origin are ignored so an attacker cannot poison
    /// the symmetric-issuer bit via reflection endpoints.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_response(
        &self,
        origin: &str,
        status: StatusCode,
        req_headers: &HeaderMap,
        req_query: Option<&str>,
        req_body: &[u8],
        resp_headers: &HeaderMap,
        resp_body: &[u8],
    ) {
        if !status.is_success() {
            return;
        }
        let body_slice = &resp_body[..resp_body.len().min(MAX_RESPONSE_OBSERVE_BYTES)];
        let candidates = extract_public_key_candidates(body_slice);

        let mut header_tokens = Vec::new();
        collect_response_header_tokens(resp_headers, &mut header_tokens);
        let mut body_tokens = Vec::new();
        if !body_slice.is_empty() && contains_subslice(body_slice, b"eyJ") {
            let text = String::from_utf8_lossy(body_slice);
            collect_response_body_tokens(&text, &mut body_tokens);
        }

        if candidates.is_empty() && header_tokens.is_empty() && body_tokens.is_empty() {
            return;
        }

        let reflected = if !header_tokens.is_empty() || !body_tokens.is_empty() {
            collect_request_tokens(req_headers, req_query, req_body)
        } else {
            HashSet::new()
        };

        let mut origins = self
            .origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = get_or_insert_origin(&mut origins, origin);
        entry.last_seen = Instant::now();
        for candidate in candidates {
            entry.add_candidate(candidate);
        }
        for token in header_tokens.into_iter().chain(body_tokens) {
            if reflected.contains(token.as_str()) {
                continue;
            }
            let Some((alg, signing_input, sig)) = parse_verified_shaped_jws(&token) else {
                continue;
            };
            if is_asymmetric_jwt_alg(&alg) {
                entry.issued_asymmetric = true;
            } else if let Some(hmac_alg) = symmetric_hmac_algorithm(&alg) {
                // Never let a forged HS* token signed with a cached public key
                // mark the origin as a legitimate symmetric issuer.
                if !matches_any_hmac_key(hmac_alg, &entry.hmac_candidates, signing_input, &sig) {
                    entry.issued_symmetric = true;
                }
            }
        }
    }

    /// Observe only a streamed 2xx response body prefix collected after headers
    /// were already forwarded to the client.
    pub fn observe_response_body(
        &self,
        origin: &str,
        reflected: &HashSet<String>,
        resp_body: &[u8],
    ) {
        let body_slice = &resp_body[..resp_body.len().min(MAX_RESPONSE_OBSERVE_BYTES)];
        if body_slice.is_empty() {
            return;
        }
        let candidates = extract_public_key_candidates(body_slice);
        let mut body_tokens = Vec::new();
        if contains_subslice(body_slice, b"eyJ") {
            let text = String::from_utf8_lossy(body_slice);
            collect_response_body_tokens(&text, &mut body_tokens);
        }
        if candidates.is_empty() && body_tokens.is_empty() {
            return;
        }
        let mut origins = self
            .origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = get_or_insert_origin(&mut origins, origin);
        entry.last_seen = Instant::now();
        for candidate in candidates {
            entry.add_candidate(candidate);
        }
        for token in body_tokens {
            if reflected.contains(token.as_str()) {
                continue;
            }
            let Some((alg, signing_input, sig)) = parse_verified_shaped_jws(&token) else {
                continue;
            };
            if is_asymmetric_jwt_alg(&alg) {
                entry.issued_asymmetric = true;
            } else if let Some(hmac_alg) = symmetric_hmac_algorithm(&alg)
                && !matches_any_hmac_key(hmac_alg, &entry.hmac_candidates, signing_input, &sig)
            {
                entry.issued_symmetric = true;
            }
        }
    }

    fn check_symmetric_confusion(
        &self,
        origin: &str,
        algorithm: &str,
        signing_input: &str,
        signature_b64: &str,
        allow_downgrade_check: bool,
    ) -> Option<String> {
        let hmac_alg = symmetric_hmac_algorithm(algorithm)?;
        let origins = self
            .origins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = origins.get(origin)?;
        if !state.hmac_candidates.is_empty()
            && let Some(sig) = decode_base64url(signature_b64)
            && !sig.is_empty()
            && matches_any_hmac_key(hmac_alg, &state.hmac_candidates, signing_input, &sig)
        {
            return Some(format!(
                "jwt `{algorithm}` signature matches origin public key"
            ));
        }
        if allow_downgrade_check && state.issued_asymmetric && !state.issued_symmetric {
            return Some(format!(
                "jwt symmetric algorithm `{algorithm}` is not allowed for asymmetric origin"
            ));
        }
        None
    }
}

fn get_or_insert_origin<'a>(
    origins: &'a mut HashMap<String, OriginJwtState>,
    key: &str,
) -> &'a mut OriginJwtState {
    if !origins.contains_key(key) {
        if origins.len() >= MAX_OBSERVED_ORIGINS
            && let Some(oldest_key) = origins
                .iter()
                .min_by_key(|(_, state)| state.last_seen)
                .map(|(k, _)| k.clone())
        {
            origins.remove(&oldest_key);
        }
        origins.insert(key.to_owned(), OriginJwtState::new());
    }
    origins.get_mut(key).expect("origin inserted")
}

/// Returns a human-readable policy violation for the first matching JWT in the
/// request headers or cookies.
pub fn violation(headers: &HeaderMap, policy: &Jwt) -> Option<String> {
    violation_in_request(headers, None, &[], policy)
}

/// Inspect headers, the query string, and the request body for compact JWT or
/// JWE tokens. A policy that only sees `Authorization` misses custom token
/// headers and tokens carried in JSON or form parameters.
pub fn violation_in_request(
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
    policy: &Jwt,
) -> Option<String> {
    violation_in_request_with_observer(headers, query, body, policy, None)
}

/// Inspect headers, the query string, and the request body for compact JWT or
/// JWE tokens, optionally consulting an [`JwtOriginObserver`] for
/// origin-observed algorithm-confusion detection.
pub fn violation_in_request_with_observer(
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
    policy: &Jwt,
    observer: Option<(&JwtOriginObserver, &str)>,
) -> Option<String> {
    if !policy.is_active() {
        return None;
    }
    let strict_policy = policy.enabled && !policy.allowed_algorithms.is_empty();
    let active_observer = if policy.algorithm_confusion {
        observer
    } else {
        None
    };
    if !strict_policy && !policy.scalar_identity_claims && active_observer.is_none() {
        return None;
    }
    let ctx = InspectContext {
        policy,
        strict_policy,
        observer: active_observer,
    };

    for (name, value) in headers {
        let text = String::from_utf8_lossy(value.as_bytes());
        if name == http::header::AUTHORIZATION {
            let trimmed = text.trim();
            let credential = trimmed
                .split_once(|ch: char| ch.is_ascii_whitespace())
                .map_or(trimmed, |(_, rest)| rest.trim());
            if let Some(reason) = check_structured_field(credential, ctx, true) {
                return Some(reason);
            }
        } else if name == http::header::COOKIE {
            for pair in text.split(';') {
                let val = pair.split_once('=').map_or(pair, |(_, v)| v).trim();
                if let Some(reason) = check_structured_field(val, ctx, false) {
                    return Some(reason);
                }
            }
        } else if let Some(reason) = check_structured_field(&text, ctx, false) {
            return Some(reason);
        }
        if let Some(reason) = check_text(&text, ctx, name == http::header::AUTHORIZATION) {
            return Some(reason);
        }
    }
    if let Some(query) = query {
        for pair in query.split('&') {
            let val = pair.split_once('=').map_or(pair, |(_, v)| v);
            if let Some(reason) = check_structured_field(val, ctx, false) {
                return Some(reason);
            }
        }
        if let Some(reason) = check_text(query, ctx, false) {
            return Some(reason);
        }
    }
    if !body.is_empty() {
        let text = String::from_utf8_lossy(body);
        if let Some(reason) = check_structured_body(headers, body, &text, ctx) {
            return Some(reason);
        }
        if let Some(reason) = check_text(&text, ctx, false) {
            return Some(reason);
        }
        // Inspect the representations the origin's form or JSON parser hands
        // to the application: form decode resolves `%2E` and `+`, and JSON
        // unescaping resolves `\u002E`. Under default-only inspection, skip
        // body-form expansion unless the body carries escape or JWT markers.
        if strict_policy || text.contains("eyJ") || text.contains('%') || text.contains("\\u") {
            let decoded = crate::decoding::decoded_body_forms(body, headers);
            if strict_policy && !decoded.complete {
                return Some("jwt body forms exceed the inspection bound".to_owned());
            }
            for form in decoded.forms {
                if let Some(reason) = check_text(&form, ctx, false) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct InspectContext<'a> {
    policy: &'a Jwt,
    strict_policy: bool,
    observer: Option<(&'a JwtOriginObserver, &'a str)>,
}

/// Inspect a single extracted structured field value (a header credential,
/// cookie value, form/query parameter value, or JSON leaf string) without
/// splitting on punctuation that lenient origin base64 decoders skip.
fn check_structured_field(
    value: &str,
    ctx: InspectContext<'_>,
    structured_auth: bool,
) -> Option<String> {
    if !structured_auth && !value.contains("eyJ") && !value.contains('%') {
        return None;
    }
    for form in crate::decoding::percent_decode_forms(value) {
        if !structured_auth && !form.contains("eyJ") {
            continue;
        }
        for run in form.split_whitespace() {
            let bytes = run.as_bytes();
            let total_dots = bytes.iter().filter(|byte| **byte == b'.').count();
            if structured_auth
                && matches!(total_dots, 2 | 4)
                && !run.starts_with("eyJ")
                && let Some(reason) = check_candidate(run, ctx, true)
            {
                return Some(reason);
            }
            if !run.contains("eyJ") {
                continue;
            }
            let mut dots_before = 0usize;
            let mut scanned = 0usize;
            for (index, _) in run.match_indices("eyJ") {
                while scanned < index {
                    if bytes[scanned] == b'.' {
                        dots_before += 1;
                    }
                    scanned += 1;
                }
                let remaining_dots = total_dots.saturating_sub(dots_before);
                if !matches!(remaining_dots, 2 | 4) {
                    continue;
                }
                let candidate = &run[index..];
                if let Some(reason) = check_candidate(candidate, ctx, structured_auth) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

fn check_structured_body(
    headers: &HeaderMap,
    body: &[u8],
    text: &str,
    ctx: InspectContext<'_>,
) -> Option<String> {
    let media = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media == "application/x-www-form-urlencoded" {
        for pair in text.split('&') {
            let val = pair.split_once('=').map_or(pair, |(_, v)| v);
            if let Some(reason) = check_structured_field(val, ctx, false) {
                return Some(reason);
            }
        }
    }
    let trimmed = body
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(body)
        .trim_ascii_start();
    if (media.contains("json") || trimmed.starts_with(b"{") || trimmed.starts_with(b"["))
        && let Ok(value) = serde_json::from_slice::<serde_json::Value>(trimmed)
    {
        let mut budget = 1024usize;
        return check_json_strings(&value, ctx, 0, &mut budget);
    }
    None
}

fn check_json_strings(
    value: &serde_json::Value,
    ctx: InspectContext<'_>,
    depth: usize,
    budget: &mut usize,
) -> Option<String> {
    if depth > 32 || *budget == 0 {
        return None;
    }
    match value {
        serde_json::Value::String(text) => {
            *budget = budget.saturating_sub(1);
            check_structured_field(text, ctx, false)
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|item| check_json_strings(item, ctx, depth + 1, budget)),
        serde_json::Value::Object(map) => map
            .values()
            .find_map(|item| check_json_strings(item, ctx, depth + 1, budget)),
        _ => None,
    }
}

fn check_text(text: &str, ctx: InspectContext<'_>, structured_auth: bool) -> Option<String> {
    if !ctx.strict_policy && !text.contains('.') && !text.contains('%') {
        return None;
    }
    let forms = crate::decoding::percent_decode_forms(text);
    for form in forms {
        for token in token_candidates(form.as_ref()) {
            if let Some(reason) = check_candidate(token, ctx, structured_auth) {
                return Some(reason);
            }
        }
        // A lenient base64 decoder on the origin may skip punctuation that
        // splits our token scanner. Scan compact runs anchored at the JWT
        // header prefix too, so `eyJ...!.payload.signature` still reaches the
        // header check.
        //
        // The scan is linear: each run is segmented once, its dot count is
        // computed once, and an occurrence is examined only when its suffix
        // has the three- or five-segment JWT/JWE shape. A repeated `eyJ` run
        // therefore costs one pass instead of one tail scan per occurrence.
        for run in form.split(is_token_terminator) {
            if !run.contains("eyJ") {
                continue;
            }
            let bytes = run.as_bytes();
            let total_dots = bytes.iter().filter(|byte| **byte == b'.').count();
            let mut dots_before = 0usize;
            let mut scanned = 0usize;
            for (index, _) in run.match_indices("eyJ") {
                while scanned < index {
                    if bytes[scanned] == b'.' {
                        dots_before += 1;
                    }
                    scanned += 1;
                }
                let remaining_dots = total_dots.saturating_sub(dots_before);
                if !matches!(remaining_dots, 2 | 4) {
                    continue;
                }
                let candidate = &run[index..];
                if let Some(reason) = check_candidate(candidate, ctx, structured_auth) {
                    return Some(reason);
                }
            }
        }
    }
    None
}

fn check_candidate(
    candidate: &str,
    ctx: InspectContext<'_>,
    structured_auth: bool,
) -> Option<String> {
    if candidate.len() > MAX_TOKEN_BYTES {
        let parts: Vec<&str> = candidate.split('.').collect();
        if !matches!(parts.len(), 3 | 5) {
            return None;
        }
        if ctx.strict_policy {
            if !parts[0].starts_with("eyJ") && !looks_like_jwt(candidate) {
                return None;
            }
            return Some("jwt is too large to inspect".to_owned());
        }
        if parts[0].len() > MAX_DEFAULT_HEADER_INSPECT_BYTES {
            if is_oversized_jwt_header(&parts, structured_auth) {
                return Some("jwt header is too large to inspect".to_owned());
            }
            return None;
        }
        if has_valid_jwt_header_prefix(candidate) {
            return Some("jwt is too large to inspect".to_owned());
        }
        return None;
    }
    check_token(candidate, ctx, structured_auth)
}

/// Characters that end a compact token run in the loose fallback scan. A
/// lenient origin decoder can skip punctuation inside a token, so the check
/// anchors on `eyJ` and deliberately allows the characters that the strict
/// scanner treats as separators.
fn is_token_terminator(character: char) -> bool {
    character.is_whitespace()
        || matches!(
            character,
            '"' | '\'' | ',' | ';' | '&' | '(' | ')' | '[' | ']' | '{' | '}'
        )
}

/// Split text into compact-token candidates. JWT and JWE segments use the
/// base64url alphabet plus `.` and optional `=` padding.
fn token_candidates(text: &str) -> Vec<&str> {
    let mut candidates = Vec::new();
    let bytes = text.as_bytes();
    let mut start = None;
    for (index, byte) in bytes.iter().enumerate() {
        let token_byte =
            byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'+' | b'/' | b'.');
        match (token_byte, start) {
            (true, None) => start = Some(index),
            (false, Some(begin)) => {
                if index > begin && text[begin..index].contains('.') {
                    candidates.push(&text[begin..index]);
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(begin) = start
        && bytes.len() > begin
        && text[begin..].contains('.')
    {
        candidates.push(&text[begin..]);
    }
    candidates
}

/// Whether a token has the compact segment shape of a JWT (three parts) or a
/// JWE (five parts) and a header segment whose bounded prefix decodes to a JSON
/// object.
fn looks_like_jwt(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    if !matches!(parts.len(), 3 | 5) {
        return false;
    }
    decode_base64url_prefix(parts[0], MAX_PREFIX_B64_BYTES)
        .is_some_and(|decoded| json_start(&decoded).starts_with(b"{"))
}

/// Whether `bytes` begins with a JSON object opening followed by a quoted
/// member name (`{"key"...`), returning the leading member name if ASCII.
fn leading_json_object_key(bytes: &[u8]) -> Option<&str> {
    let rest = json_start(bytes).strip_prefix(b"{")?.trim_ascii_start();
    let after_quote = rest.strip_prefix(b"\"")?;
    let end = after_quote.iter().position(|&b| b == b'"')?;
    if end == 0 || end > 32 {
        return None;
    }
    let key = std::str::from_utf8(&after_quote[..end]).ok()?;
    let after_key = after_quote[end + 1..].trim_ascii_start();
    after_key.starts_with(b":").then_some(key)
}

fn is_registered_jose_header_key(key: &str) -> bool {
    matches!(
        key,
        "alg"
            | "typ"
            | "kid"
            | "jku"
            | "jwk"
            | "x5u"
            | "x5c"
            | "x5t"
            | "x5t#S256"
            | "cty"
            | "crit"
            | "enc"
            | "zip"
            | "epk"
            | "apu"
            | "apv"
            | "iv"
            | "tag"
            | "p2s"
            | "p2c"
    )
}

fn segment_looks_like_json_object(segment: &str) -> bool {
    !segment.is_empty()
        && decode_base64url_prefix(segment, MAX_PREFIX_B64_BYTES)
            .is_some_and(|decoded| json_start(&decoded).starts_with(b"{"))
}

/// Whether a 3- or 5-part compact token whose header exceeds
/// [`MAX_DEFAULT_HEADER_INSPECT_BYTES`] is structurally a JWT/JWE header
/// padding attempt rather than unrelated long prose/data.
fn is_oversized_jwt_header(parts: &[&str], structured_auth: bool) -> bool {
    if !matches!(parts.len(), 3 | 5) || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    // Punctuation-smuggled `eyJ...` header inside `Authorization` or paired
    // with a JSON-object payload segment fails closed so lenient origin base64
    // decoders cannot recover an oversized header.
    let payload_is_json = parts.len() == 3 && segment_looks_like_json_object(parts[1]);
    if parts[0].starts_with("eyJ")
        && (structured_auth || payload_is_json)
        && decode_base64url_prefix(parts[0], MAX_PREFIX_B64_BYTES).is_none()
    {
        return true;
    }
    let Some(hdr_prefix) = decode_base64url_prefix(parts[0], MAX_PREFIX_B64_BYTES) else {
        return false;
    };
    let Some(first_key) = leading_json_object_key(&hdr_prefix) else {
        return false;
    };
    if structured_auth {
        return decode_base64url_prefix(parts[1], 64).is_some();
    }
    if payload_is_json {
        return true;
    }
    is_registered_jose_header_key(first_key) && decode_base64url_prefix(parts[1], 64).is_some()
}

/// Whether an oversized candidate starts with a genuine JWT header segment
/// (a base64url JSON object with a string `alg` member). Used under default-only
/// inspection so oversized forged JWTs fail closed while unrelated long strings
/// containing `eyJ` and dots are ignored.
fn has_valid_jwt_header_prefix(candidate: &str) -> bool {
    let Some((header, _)) = candidate.split_once('.') else {
        return false;
    };
    if header.is_empty() || header.len() > MAX_DEFAULT_HEADER_INSPECT_BYTES {
        return false;
    }
    let Some(decoded) = decode_base64url(header) else {
        return false;
    };
    let decoded = json_start(&decoded);
    if !decoded.starts_with(b"{") || exceeded_json_depth(decoded, MAX_HEADER_DEPTH) {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(decoded)
        .ok()
        .and_then(|value| value.get("alg").and_then(|alg| alg.as_str()).map(|_| ()))
        .is_some()
}

/// Skip leading whitespace and a UTF-8 byte-order mark before deciding whether
/// a decoded header is a JSON object. An origin parser may accept either, and
/// a header this check treats as opaque would skip the algorithm policy.
fn json_start(decoded: &[u8]) -> &[u8] {
    let decoded = decoded.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(decoded);
    decoded.trim_ascii_start()
}

fn check_token(token: &str, ctx: InspectContext<'_>, structured_auth: bool) -> Option<String> {
    let token = token.trim().trim_matches('"');
    if token.is_empty() {
        return None;
    }
    let parts: Vec<&str> = token.split('.').collect();
    if !matches!(parts.len(), 3 | 5) {
        return None;
    }
    let header = parts[0];
    // An invalid header segment is not an opaque token: lenient origin-side
    // base64 decoders skip or reinterpret characters that this decoder
    // rejects, which is exactly how `alg: none` payloads slip through.
    if !header.starts_with("eyJ") && !looks_like_jwt(token) {
        return None;
    }
    if ctx.strict_policy {
        // Under an explicit JWT policy, any JWT-shaped token too large to
        // inspect must fail closed: the algorithm check cannot see its header.
        if token.len() > MAX_TOKEN_BYTES {
            return Some("jwt is too large to inspect".to_owned());
        }
        if header.len() > MAX_HEADER_BYTES {
            return Some("jwt header is too large to inspect".to_owned());
        }
    } else if header.len() > MAX_DEFAULT_HEADER_INSPECT_BYTES {
        // Under default-only guards, fail closed on genuine oversized JWT
        // headers (such as 6 KiB `kid` padding used to evade algorithm-
        // confusion checks) while continuing to ignore unrelated long strings.
        return is_oversized_jwt_header(&parts, structured_auth)
            .then(|| "jwt header is too large to inspect".to_owned());
    }
    let Some(decoded) = decode_base64url(header) else {
        if ctx.strict_policy
            || (header.starts_with("eyJ")
                && parts.len() == 3
                && segment_looks_like_json_object(parts[1]))
        {
            return Some("jwt header is not valid base64url".to_owned());
        }
        return None;
    };
    let decoded = json_start(&decoded);
    if !decoded.starts_with(b"{") {
        // Under an explicit policy, a `eyJ`-prefixed token whose header is not
        // a JSON object fails closed. Under default-only guards, ignore
        // non-JWT strings that merely begin with `eyJ`.
        return ctx
            .strict_policy
            .then(|| "jwt header is not a JSON object".to_owned());
    }
    if exceeded_json_depth(decoded, MAX_HEADER_DEPTH) {
        if ctx.strict_policy
            || structured_auth
            || (parts.len() == 3 && segment_looks_like_json_object(parts[1]))
        {
            return Some("jwt header is nested too deeply to inspect".to_owned());
        }
        return None;
    }
    if crate::hardening::has_duplicate_json_key(decoded) {
        // The WAF and the application may read different duplicate keys
        // (`{"alg":"none","alg":"RS256"}`), so any duplicate is rejected.
        return Some("jwt header has duplicate keys".to_owned());
    }
    let value: serde_json::Value = match serde_json::from_slice(decoded) {
        Ok(value) => value,
        Err(_) => {
            return ctx
                .strict_policy
                .then(|| "jwt header is not valid JSON".to_owned());
        }
    };
    let Some(algorithm) = value.get("alg").and_then(|value| value.as_str()) else {
        return ctx
            .strict_policy
            .then(|| "jwt header has no algorithm".to_owned());
    };
    // Once a token is confirmed to carry a valid JWT header (`alg`), an
    // oversized payload cannot be allowed to bypass claim-type inspection.
    if token.len() > MAX_TOKEN_BYTES {
        return Some("jwt is too large to inspect".to_owned());
    }
    if ctx.strict_policy
        && !ctx
            .policy
            .allowed_algorithms
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(algorithm))
    {
        return Some(format!("jwt algorithm `{algorithm}` is not allowed"));
    }
    if parts.len() == 3
        && let Some((observer, origin)) = ctx.observer
    {
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        if let Some(reason) = observer.check_symmetric_confusion(
            origin,
            algorithm,
            &signing_input,
            parts[2],
            !ctx.strict_policy,
        ) {
            return Some(reason);
        }
    }

    let need_claim_policy = ctx.strict_policy
        && (ctx.policy.require_exp
            || !ctx.policy.allowed_issuers.is_empty()
            || !ctx.policy.allowed_audiences.is_empty());

    if parts.len() == 5 {
        // Encrypted JWTs hide their claims from the WAF. A claim policy cannot
        // be enforced, so fail closed instead of forwarding an uninspected
        // token.
        if need_claim_policy {
            return Some("encrypted jwt claims cannot be inspected".to_owned());
        }
        return None;
    }
    if !need_claim_policy && !ctx.policy.scalar_identity_claims {
        return None;
    }
    let Some(payload) = decode_base64url(parts[1]) else {
        return Some("jwt payload is not valid base64url".to_owned());
    };
    let payload_trimmed = json_start(&payload);
    if !need_claim_policy && !payload_trimmed.starts_with(b"{") {
        // Generic JWS carrying a non-JSON payload is outside the default
        // JWT claim-type guard.
        return None;
    }
    if exceeded_json_depth(payload_trimmed, MAX_PAYLOAD_DEPTH) {
        return Some("jwt payload is nested too deeply to inspect".to_owned());
    }
    if crate::hardening::has_duplicate_json_key(payload_trimmed) {
        return Some("jwt payload has duplicate keys".to_owned());
    }
    let claims: serde_json::Value = match serde_json::from_slice(payload_trimmed) {
        Ok(claims) => claims,
        Err(_) => return Some("jwt payload is not valid JSON".to_owned()),
    };
    if ctx.policy.scalar_identity_claims
        && let Some(reason) = check_scalar_identity_claims(&claims)
    {
        return Some(reason);
    }
    if !need_claim_policy {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let leeway = i64::try_from(ctx.policy.leeway.as_secs()).unwrap_or(i64::MAX);
    if ctx.policy.require_exp {
        let Some(exp) = claims.get("exp").and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
        }) else {
            return Some("jwt is missing the exp claim".to_owned());
        };
        if exp.saturating_add(leeway) < now {
            return Some("jwt is expired".to_owned());
        }
    }
    if let Some(nbf) = claims.get("nbf").and_then(|value| {
        value
            .as_i64()
            .or_else(|| value.as_u64().and_then(|value| i64::try_from(value).ok()))
    }) && nbf.saturating_sub(leeway) > now
    {
        return Some("jwt is not yet valid".to_owned());
    }
    if !ctx.policy.allowed_issuers.is_empty() {
        let issuer = claims.get("iss").and_then(|value| value.as_str());
        if !issuer.is_some_and(|issuer| {
            ctx.policy
                .allowed_issuers
                .iter()
                .any(|allowed| allowed == issuer)
        }) {
            return Some("jwt issuer is not allowed".to_owned());
        }
    }
    if !ctx.policy.allowed_audiences.is_empty()
        && !audience_allowed(&claims, &ctx.policy.allowed_audiences)
    {
        return Some("jwt audience is not allowed".to_owned());
    }
    None
}

fn check_scalar_identity_claims(claims: &serde_json::Value) -> Option<String> {
    let obj = claims.as_object()?;
    for registered in ["sub", "iss", "jti", "exp", "nbf", "iat", "auth_time"] {
        if let Some(value) = obj.get(registered)
            && matches!(
                value,
                serde_json::Value::Array(_) | serde_json::Value::Object(_)
            )
        {
            return Some(format!("jwt claim `{registered}` must be a scalar"));
        }
    }
    let mut budget = MAX_CLAIM_NODES;
    walk_claim_object(obj, None, 0, &mut budget)
}

fn walk_claim_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    parent_key: Option<&str>,
    depth: usize,
    budget: &mut usize,
) -> Option<String> {
    if depth > MAX_PAYLOAD_DEPTH {
        return Some("jwt payload is nested too deeply to inspect".to_owned());
    }
    for (key, value) in obj {
        if *budget == 0 {
            return Some("jwt payload exceeds claim inspection budget".to_owned());
        }
        *budget -= 1;

        if is_query_operator_key(key) {
            return Some(format!("jwt payload contains query operator `{key}`"));
        }

        match value {
            serde_json::Value::Array(items) => {
                if is_scalar_identity_key(key) && !is_oidc_identities_array(parent_key, key) {
                    return Some(format!("jwt identity claim `{key}` must be a scalar"));
                }
                for item in items {
                    if *budget == 0 {
                        return Some("jwt payload exceeds claim inspection budget".to_owned());
                    }
                    *budget -= 1;
                    if let serde_json::Value::Object(child) = item
                        && let Some(reason) = walk_claim_object(child, Some(key), depth + 1, budget)
                    {
                        return Some(reason);
                    }
                }
            }
            serde_json::Value::Object(child) => {
                if is_scalar_identity_key(key) {
                    return Some(format!("jwt identity claim `{key}` must be a scalar"));
                }
                if let Some(reason) = walk_claim_object(child, Some(key), depth + 1, budget) {
                    return Some(reason);
                }
            }
            _ => {}
        }
    }
    None
}

/// Firebase Auth and similar OIDC providers store provider identity lists under
/// `identities: { email: ["alice@example.com"], phone: ["+1..."] }`.
fn is_oidc_identities_array(parent_key: Option<&str>, key: &str) -> bool {
    parent_key.is_some_and(|parent| parent.eq_ignore_ascii_case("identities"))
        && (key.eq_ignore_ascii_case("email")
            || key.eq_ignore_ascii_case("phone")
            || key.eq_ignore_ascii_case("mobile"))
}

fn is_query_operator_key(key: &str) -> bool {
    key.starts_with('$')
        && matches!(
            key.to_ascii_lowercase().as_str(),
            "$ne"
                | "$gt"
                | "$gte"
                | "$lt"
                | "$lte"
                | "$in"
                | "$nin"
                | "$regex"
                | "$where"
                | "$or"
                | "$and"
                | "$nor"
                | "$not"
                | "$exists"
                | "$expr"
                | "$elemmatch"
                | "$all"
                | "$size"
                | "$type"
        )
}

fn is_scalar_identity_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 32 {
        return false;
    }
    let mut normalized = String::with_capacity(key.len());
    for byte in key.bytes() {
        if byte == b'_' || byte == b'-' {
            continue;
        }
        normalized.push(byte.to_ascii_lowercase() as char);
    }
    matches!(
        normalized.as_str(),
        "id" | "uid"
            | "userid"
            | "accountid"
            | "memberid"
            | "customerid"
            | "clientid"
            | "tenantid"
            | "orgid"
            | "organizationid"
            | "ownerid"
            | "subjectid"
            | "sessionid"
            | "profileid"
            | "actorid"
            | "principalid"
            | "employeeid"
            | "personid"
            | "bid"
            | "basketid"
            | "sub"
            | "username"
            | "login"
            | "email"
            | "mail"
            | "role"
            | "phone"
            | "mobile"
            | "mobilenum"
            | "password"
            | "passwd"
            | "secret"
    )
}

fn is_asymmetric_jwt_alg(alg: &str) -> bool {
    matches!(
        alg.to_ascii_uppercase().as_str(),
        "RS256"
            | "RS384"
            | "RS512"
            | "PS256"
            | "PS384"
            | "PS512"
            | "ES256"
            | "ES384"
            | "ES512"
            | "ES256K"
            | "EDDSA"
    )
}

fn symmetric_hmac_algorithm(alg: &str) -> Option<hmac::Algorithm> {
    match alg.to_ascii_uppercase().as_str() {
        "HS256" => Some(hmac::HMAC_SHA256),
        "HS384" => Some(hmac::HMAC_SHA384),
        "HS512" => Some(hmac::HMAC_SHA512),
        _ => None,
    }
}

fn matches_any_hmac_key(
    alg: hmac::Algorithm,
    keys: &[Vec<u8>],
    signing_input: &str,
    signature: &[u8],
) -> bool {
    keys.iter().any(|secret| {
        let key = hmac::Key::new(alg, secret);
        hmac::verify(&key, signing_input.as_bytes(), signature).is_ok()
    })
}

fn parse_verified_shaped_jws(token: &str) -> Option<(String, &str, Vec<u8>)> {
    let token = token.trim().trim_matches('"');
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let first_dot = token.find('.')?;
    let rest = &token[first_dot + 1..];
    let second_dot_rel = rest.find('.')?;
    let header_b64 = &token[..first_dot];
    let payload_b64 = &rest[..second_dot_rel];
    let sig_b64 = &rest[second_dot_rel + 1..];
    if sig_b64.is_empty() || sig_b64.contains('.') || header_b64.len() > MAX_HEADER_BYTES {
        return None;
    }
    let header_bytes = decode_base64url(header_b64)?;
    let header_json = json_start(&header_bytes);
    if !header_json.starts_with(b"{") || exceeded_json_depth(header_json, MAX_HEADER_DEPTH) {
        return None;
    }
    let header_val: serde_json::Value = serde_json::from_slice(header_json).ok()?;
    let alg = header_val.get("alg")?.as_str()?.to_owned();
    let payload_bytes = decode_base64url(payload_b64)?;
    if !json_start(&payload_bytes).starts_with(b"{") {
        return None;
    }
    let sig = decode_base64url(sig_b64)?;
    if sig.is_empty() {
        return None;
    }
    let signing_input = &token[..first_dot + 1 + second_dot_rel];
    Some((alg, signing_input, sig))
}

fn collect_request_tokens(
    headers: &HeaderMap,
    query: Option<&str>,
    body: &[u8],
) -> HashSet<String> {
    let mut set = HashSet::new();
    for (_, value) in headers {
        if set.len() >= MAX_REQUEST_TOKENS_FOR_REFLECTION {
            return set;
        }
        let text = String::from_utf8_lossy(value.as_bytes());
        if text.contains("eyJ") {
            for candidate in token_candidates(&text) {
                if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                    set.insert(candidate.to_owned());
                    if set.len() >= MAX_REQUEST_TOKENS_FOR_REFLECTION {
                        return set;
                    }
                }
            }
        }
    }
    if let Some(query) = query
        && query.contains("eyJ")
    {
        for candidate in token_candidates(query) {
            if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                set.insert(candidate.to_owned());
                if set.len() >= MAX_REQUEST_TOKENS_FOR_REFLECTION {
                    return set;
                }
            }
        }
    }
    if !body.is_empty() && contains_subslice(body, b"eyJ") {
        let slice = &body[..body.len().min(MAX_RESPONSE_OBSERVE_BYTES)];
        let text = String::from_utf8_lossy(slice);
        for candidate in token_candidates(&text) {
            if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                set.insert(candidate.to_owned());
                if set.len() >= MAX_REQUEST_TOKENS_FOR_REFLECTION {
                    return set;
                }
            }
        }
    }
    set
}

fn collect_response_header_tokens(headers: &HeaderMap, out: &mut Vec<String>) {
    for (_, value) in headers {
        if out.len() >= 16 {
            return;
        }
        let text = String::from_utf8_lossy(value.as_bytes());
        if !text.contains("eyJ") {
            continue;
        }
        for candidate in token_candidates(&text) {
            if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                out.push(candidate.to_owned());
                if out.len() >= 16 {
                    return;
                }
            }
        }
    }
}

fn collect_response_body_tokens(text: &str, out: &mut Vec<String>) {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        let mut budget = MAX_JSON_STRINGS_PER_RESPONSE;
        collect_json_response_tokens(&value, 0, &mut budget, out);
        return;
    }
    for candidate in token_candidates(text) {
        if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
            out.push(candidate.to_owned());
            if out.len() >= 16 {
                return;
            }
        }
    }
}

fn collect_json_response_tokens(
    value: &serde_json::Value,
    depth: usize,
    budget: &mut usize,
    out: &mut Vec<String>,
) {
    if depth > 16 || *budget == 0 || out.len() >= 16 {
        return;
    }
    match value {
        serde_json::Value::String(text) => {
            *budget = budget.saturating_sub(1);
            if text.contains("eyJ") {
                for candidate in token_candidates(text) {
                    if candidate.starts_with("eyJ") && candidate.matches('.').count() == 2 {
                        out.push(candidate.to_owned());
                        if out.len() >= 16 {
                            return;
                        }
                    }
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_response_tokens(item, depth + 1, budget, out);
                if *budget == 0 || out.len() >= 16 {
                    return;
                }
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_json_response_tokens(item, depth + 1, budget, out);
                if *budget == 0 || out.len() >= 16 {
                    return;
                }
            }
        }
        _ => {}
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn extract_public_key_candidates(body: &[u8]) -> Vec<Vec<u8>> {
    let mut candidates = Vec::new();
    if body.is_empty() {
        return candidates;
    }
    if contains_subslice(body, b"-----BEGIN ") {
        let text = String::from_utf8_lossy(body);
        extract_pem_public_keys(body, &text, &mut candidates);
    }
    if contains_subslice(body, b"\"kty\"") {
        let trimmed = body
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(body)
            .trim_ascii_start();
        if trimmed.starts_with(b"{")
            && let Ok(value) = serde_json::from_slice::<serde_json::Value>(trimmed)
        {
            extract_jwks_rsa_public_keys(&value, &mut candidates);
        }
    }
    candidates
}

fn push_unique_candidate(out: &mut Vec<Vec<u8>>, candidate: Vec<u8>) {
    if candidate.is_empty()
        || candidate.len() > MAX_PUBLIC_KEY_BYTES
        || out.len() >= MAX_HMAC_CANDIDATES_PER_ORIGIN
    {
        return;
    }
    if !out.iter().any(|existing| existing == &candidate) {
        out.push(candidate);
    }
}

fn extract_pem_public_keys(raw_body: &[u8], text: &str, out: &mut Vec<Vec<u8>>) {
    const LABELS: &[&str] = &[
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "EC PUBLIC KEY",
        "CERTIFICATE",
    ];
    let mut found_any = false;
    let mut count = 0usize;
    for label in LABELS {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let mut search = text;
        while count < MAX_KEYS_PER_RESPONSE {
            let Some(start_idx) = search.find(&begin) else {
                break;
            };
            let rest = &search[start_idx..];
            let Some(end_rel) = rest.find(&end) else {
                break;
            };
            let block_end = end_rel + end.len();
            let block = &rest[..block_end];
            search = &rest[block_end..];
            if block.len() > MAX_PUBLIC_KEY_BYTES {
                continue;
            }
            found_any = true;
            count += 1;
            add_pem_variants(label, block, out);
        }
    }
    if found_any && raw_body.len() <= MAX_PUBLIC_KEY_BYTES {
        push_unique_candidate(out, raw_body.to_vec());
    }
}

fn add_pem_variants(label: &str, block: &str, out: &mut Vec<Vec<u8>>) {
    let lf_trimmed = block.replace("\r\n", "\n");
    let lf_trimmed = lf_trimmed.trim();
    push_unique_candidate(out, lf_trimmed.as_bytes().to_vec());
    let mut lf_nl = lf_trimmed.as_bytes().to_vec();
    lf_nl.push(b'\n');
    push_unique_candidate(out, lf_nl);

    let crlf_trimmed = lf_trimmed.replace('\n', "\r\n");
    push_unique_candidate(out, crlf_trimmed.as_bytes().to_vec());
    let mut crlf_nl = crlf_trimmed.into_bytes();
    crlf_nl.extend_from_slice(b"\r\n");
    push_unique_candidate(out, crlf_nl);

    let b64_body: String = lf_trimmed
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    if b64_body.is_empty() {
        return;
    }
    push_unique_candidate(out, b64_body.as_bytes().to_vec());
    let Some(der) = decode_base64_standard(&b64_body) else {
        return;
    };
    push_unique_candidate(out, der.clone());

    if label == "RSA PUBLIC KEY" {
        let spki = wrap_rsa_pkcs1_in_spki(&der);
        add_der_and_pem_variants("PUBLIC KEY", &spki, out);
    } else if label == "PUBLIC KEY"
        && let Some(pkcs1) = unwrap_rsa_spki_to_pkcs1(&der)
    {
        add_der_and_pem_variants("RSA PUBLIC KEY", &pkcs1, out);
    }
}

fn add_der_and_pem_variants(label: &str, der: &[u8], out: &mut Vec<Vec<u8>>) {
    push_unique_candidate(out, der.to_vec());
    let pem = encode_pem(label, der);
    let trimmed = pem.trim_end_matches('\n');
    push_unique_candidate(out, trimmed.as_bytes().to_vec());
    push_unique_candidate(out, pem.into_bytes());
}

fn extract_jwks_rsa_public_keys(value: &serde_json::Value, out: &mut Vec<Vec<u8>>) {
    let mut extracted = 0usize;
    if let Some(keys) = value.get("keys").and_then(|v| v.as_array()) {
        for key in keys {
            if extracted >= MAX_KEYS_PER_RESPONSE {
                break;
            }
            if extract_single_rsa_jwk(key, out) {
                extracted += 1;
            }
        }
    } else {
        extract_single_rsa_jwk(value, out);
    }
}

fn extract_single_rsa_jwk(value: &serde_json::Value, out: &mut Vec<Vec<u8>>) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
        return false;
    }
    let Some(n_b64) = obj.get("n").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(e_b64) = obj.get("e").and_then(|v| v.as_str()) else {
        return false;
    };
    if n_b64.len() > 2048 || e_b64.len() > 64 {
        return false;
    }
    let (Some(n), Some(e)) = (decode_base64url(n_b64), decode_base64url(e_b64)) else {
        return false;
    };
    if n.is_empty() || e.is_empty() {
        return false;
    }
    let pkcs1 = encode_rsa_pkcs1_der(&n, &e);
    let spki = wrap_rsa_pkcs1_in_spki(&pkcs1);
    add_der_and_pem_variants("RSA PUBLIC KEY", &pkcs1, out);
    add_der_and_pem_variants("PUBLIC KEY", &spki, out);
    true
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    encode_der_length(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_der_integer(unsigned_be: &[u8]) -> Vec<u8> {
    let stripped = unsigned_be
        .iter()
        .position(|&b| b != 0)
        .map_or(&unsigned_be[unsigned_be.len().saturating_sub(1)..], |pos| {
            &unsigned_be[pos..]
        });
    let mut body = Vec::with_capacity(stripped.len() + 1);
    if stripped.first().is_some_and(|&b| b & 0x80 != 0) {
        body.push(0x00);
    }
    body.extend_from_slice(stripped);
    encode_der_tlv(0x02, &body)
}

fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut seq = encode_der_integer(n);
    seq.extend_from_slice(&encode_der_integer(e));
    encode_der_tlv(0x30, &seq)
}

// AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1, NULL params).
const RSA_ALG_ID_DER: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
];

fn wrap_rsa_pkcs1_in_spki(pkcs1: &[u8]) -> Vec<u8> {
    let mut bit_string_body = Vec::with_capacity(pkcs1.len() + 1);
    bit_string_body.push(0x00);
    bit_string_body.extend_from_slice(pkcs1);
    let bit_string = encode_der_tlv(0x03, &bit_string_body);
    let mut seq = Vec::with_capacity(RSA_ALG_ID_DER.len() + bit_string.len());
    seq.extend_from_slice(RSA_ALG_ID_DER);
    seq.extend_from_slice(&bit_string);
    encode_der_tlv(0x30, &seq)
}

fn unwrap_rsa_spki_to_pkcs1(spki: &[u8]) -> Option<Vec<u8>> {
    let seq = parse_der_tlv(spki, 0x30)?.0;
    let rest = seq.strip_prefix(RSA_ALG_ID_DER)?;
    let (bit_string, trailing) = parse_der_tlv(rest, 0x03)?;
    if !trailing.is_empty() || bit_string.first() != Some(&0x00) {
        return None;
    }
    let inner = &bit_string[1..];
    if inner.first() != Some(&0x30) {
        return None;
    }
    Some(inner.to_vec())
}

fn parse_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if input.first() != Some(&expected_tag) || input.len() < 2 {
        return None;
    }
    let first_len = input[1];
    let (len, header_len): (usize, usize) = if first_len < 0x80 {
        (usize::from(first_len), 2)
    } else if first_len == 0x81 {
        if input.len() < 3 {
            return None;
        }
        (usize::from(input[2]), 3)
    } else if first_len == 0x82 {
        if input.len() < 4 {
            return None;
        }
        (usize::from(u16::from_be_bytes([input[2], input[3]])), 4)
    } else {
        return None;
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[header_len..end], &input[end..]))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64_standard(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let mut buf = 0u32;
        for (idx, &byte) in chunk.iter().enumerate() {
            buf |= u32::from(byte) << (16 - idx * 8);
        }
        for idx in 0..4 {
            if idx <= chunk.len() {
                out.push(TABLE[((buf >> (18 - idx * 6)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn decode_base64_standard(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    decode_base64url(&cleaned)
}

fn audience_allowed(claims: &serde_json::Value, allowed: &[String]) -> bool {
    match claims.get("aud") {
        Some(serde_json::Value::String(audience)) => allowed.iter().any(|entry| entry == audience),
        Some(serde_json::Value::Array(audiences)) => audiences.iter().any(|audience| {
            audience
                .as_str()
                .is_some_and(|audience| allowed.iter().any(|entry| entry == audience))
        }),
        _ => false,
    }
}

fn exceeded_json_depth(json: &[u8], limit: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in json {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Decode at most `max_b64_bytes` from the start of a base64url segment,
/// rounding down to a 4-character quantum when truncating so partial trailing
/// bits do not corrupt the decoded prefix.
fn decode_base64url_prefix(input: &str, max_b64_bytes: usize) -> Option<Vec<u8>> {
    if input.len() <= max_b64_bytes {
        return decode_base64url(input);
    }
    let quantum = max_b64_bytes & !3;
    if quantum == 0 {
        return None;
    }
    decode_base64url(&input[..quantum])
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((buffer >> bits) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use http::header::AUTHORIZATION;

    fn policy() -> Jwt {
        Jwt {
            enabled: true,
            allowed_algorithms: vec!["RS256".to_owned()],
            require_exp: false,
            allowed_issuers: Vec::new(),
            allowed_audiences: Vec::new(),
            leeway: std::time::Duration::ZERO,
            scalar_identity_claims: true,
            algorithm_confusion: true,
        }
    }

    fn default_policy() -> Jwt {
        Jwt {
            enabled: false,
            allowed_algorithms: Vec::new(),
            require_exp: false,
            allowed_issuers: Vec::new(),
            allowed_audiences: Vec::new(),
            leeway: std::time::Duration::from_secs(60),
            scalar_identity_claims: true,
            algorithm_confusion: true,
        }
    }

    fn token(header: &str, payload: &str) -> String {
        format!("{header}.{payload}.c2ln")
    }

    fn encode(value: &str) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::new();
        for chunk in value.as_bytes().chunks(3) {
            let mut buffer = 0u32;
            for (index, byte) in chunk.iter().enumerate() {
                buffer |= u32::from(*byte) << (16 - index * 8);
            }
            for index in 0..4 {
                if index <= chunk.len() {
                    output.push(TABLE[((buffer >> (18 - index * 6)) & 0x3f) as usize] as char);
                }
            }
        }
        output
    }

    fn bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    #[test]
    fn rejects_a_disallowed_bearer_algorithm() {
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");
        assert!(violation(&bearer(&hs), &policy()).is_some());
    }

    #[test]
    fn allows_the_configured_algorithm() {
        let rs = token("eyJhbGciOiJSUzI1NiJ9", "e30");
        assert_eq!(violation(&bearer(&rs), &policy()), None);
    }

    #[test]
    fn rejects_a_disallowed_cookie_algorithm() {
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("session=opaque; access_token={hs}")).unwrap(),
        );
        assert!(violation(&headers, &policy()).is_some());
    }

    #[test]
    fn opaque_tokens_and_malformed_headers_are_ignored() {
        assert_eq!(violation(&bearer("opaque-session-token"), &policy()), None);
        assert_eq!(violation(&bearer("!!!.e30.c2ln"), &policy()), None);
    }

    #[test]
    fn empty_policy_disables_the_check() {
        let mut disabled = policy();
        disabled.enabled = false;
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");
        assert_eq!(violation(&bearer(&hs), &disabled), None);
    }

    #[test]
    fn claim_policy_enforces_exp_issuer_and_audience() {
        let mut policy = policy();
        policy.require_exp = true;
        policy.allowed_issuers = vec!["https://issuer.example".to_owned()];
        policy.allowed_audiences = vec!["kunato-lab".to_owned()];
        let good = format!(
            "{{\"exp\":{},\"iss\":\"https://issuer.example\",\"aud\":\"kunato-lab\"}}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600
        );
        let good_token = token("eyJhbGciOiJSUzI1NiJ9", &encode(&good));
        assert_eq!(violation(&bearer(&good_token), &policy), None);

        let expired = format!(
            "{{\"exp\":{},\"iss\":\"https://issuer.example\",\"aud\":\"kunato-lab\"}}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                - 10
        );
        assert!(
            violation(
                &bearer(&token("eyJhbGciOiJSUzI1NiJ9", &encode(&expired))),
                &policy
            )
            .is_some()
        );

        let wrong_issuer =
            "{\"exp\":9999999999,\"iss\":\"https://evil.example\",\"aud\":\"kunato-lab\"}";
        assert!(
            violation(
                &bearer(&token("eyJhbGciOiJSUzI1NiJ9", &encode(wrong_issuer))),
                &policy
            )
            .is_some()
        );
    }

    #[test]
    fn oversized_jwt_headers_fail_closed() {
        let padding = "a".repeat(1200);
        let header = encode(&format!("{{\"alg\":\"HS256\",\"x\":\"{padding}\"}}"));
        let oversized = token(&header, "e30");
        assert_eq!(
            violation(&bearer(&oversized), &policy()),
            Some("jwt header is too large to inspect".to_owned())
        );

        let long = format!("{header}.{}.c2ln", "e".repeat(9000));
        assert_eq!(
            violation(&bearer(&long), &policy()),
            Some("jwt is too large to inspect".to_owned())
        );

        let opaque = "a".repeat(9000);
        assert_eq!(violation(&bearer(&opaque), &policy()), None);
    }

    #[test]
    fn deeply_nested_headers_fail_closed_instead_of_skipping_the_policy() {
        for depth in [126, 127, 128, 200] {
            let header = format!(
                "{{\"alg\":\"none\",\"x\":{}{}}}",
                "[".repeat(depth),
                "]".repeat(depth)
            );
            let token = token(&encode(&header), "e30");
            assert_eq!(
                violation(&bearer(&token), &policy()),
                Some("jwt header is nested too deeply to inspect".to_owned()),
                "depth {depth}"
            );
        }
        let deep = format!(
            "{{\"alg\":\"RS256\",\"x\":{}{}}}",
            "[".repeat(40),
            "]".repeat(40)
        );
        assert_eq!(
            violation(&bearer(&token(&encode(&deep), "e30")), &policy()),
            Some("jwt header is nested too deeply to inspect".to_owned())
        );
    }

    #[test]
    fn unparseable_headers_fail_closed() {
        let invalid = encode("{\"alg\":}");
        assert_eq!(
            violation(&bearer(&token(&invalid, "e30")), &policy()),
            Some("jwt header is not valid JSON".to_owned())
        );
        let missing = encode("{\"typ\":\"JWT\"}");
        assert_eq!(
            violation(&bearer(&token(&missing, "e30")), &policy()),
            Some("jwt header has no algorithm".to_owned())
        );
        let bom = encode("\u{feff}{\"alg\":\"none\"}");
        assert!(
            violation(&bearer(&token(&bom, "e30")), &policy()).is_some(),
            "a BOM-prefixed header must not be treated as an opaque token"
        );
    }

    #[test]
    fn deep_payloads_under_a_claim_policy_fail_closed() {
        let mut claim_policy = policy();
        claim_policy.require_exp = true;
        let payload = encode(&format!(
            "{{\"exp\":1,\"x\":{}{}}}",
            "[".repeat(200),
            "]".repeat(200)
        ));
        assert!(
            violation(
                &bearer(&token("eyJhbGciOiJSUzI1NiJ9", &payload)),
                &claim_policy
            )
            .is_some()
        );
    }

    #[test]
    fn duplicate_header_keys_are_rejected() {
        let header = encode(r#"{"alg":"RS256","alg":"none"}"#);
        assert_eq!(
            violation(&bearer(&token(&header, "e30")), &policy()),
            Some("jwt header has duplicate keys".to_owned())
        );

        let mut claim_policy = policy();
        claim_policy.require_exp = true;
        let payload = encode(r#"{"exp":1,"exp":9999999999}"#);
        assert_eq!(
            violation(
                &bearer(&token("eyJhbGciOiJSUzI1NiJ9", &payload)),
                &claim_policy
            ),
            Some("jwt payload has duplicate keys".to_owned())
        );

        let whitespace_header = encode(r#" {"alg":"none"}"#);
        let oversized = format!("{whitespace_header}.{}.c2ln", "e".repeat(9000));
        assert_eq!(
            violation(&bearer(&oversized), &policy()),
            Some("jwt is too large to inspect".to_owned())
        );
    }

    #[test]
    fn whitespace_and_encoded_cookies_are_inspected() {
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer\t{hs}")).unwrap(),
        );
        assert!(violation(&headers, &policy()).is_some());

        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("access={}", hs.replace('.', "%2E"))).unwrap(),
        );
        assert!(violation(&headers, &policy()).is_some());
    }

    #[test]
    fn custom_headers_query_and_body_tokens_are_inspected() {
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-access-token",
            HeaderValue::from_str(&hs).expect("header"),
        );
        assert!(violation(&headers, &policy()).is_some());

        assert!(
            violation_in_request(
                &HeaderMap::new(),
                Some(&format!("access_token={hs}")),
                b"",
                &policy()
            )
            .is_some()
        );
        assert!(
            violation_in_request(
                &HeaderMap::new(),
                None,
                format!("{{\"access_token\":\"{hs}\"}}").as_bytes(),
                &policy()
            )
            .is_some()
        );
    }

    #[test]
    fn encrypted_tokens_and_invalid_headers_fail_closed() {
        let jwe = format!(
            "{}.e30.aXY.aXY.c2lnLnRhZw",
            encode(r#"{"alg":"HS256","enc":"A256GCM"}"#)
        );
        assert_eq!(
            violation(&bearer(&jwe), &policy()),
            Some("jwt algorithm `HS256` is not allowed".to_owned())
        );

        let mut claim_policy = policy();
        claim_policy.allowed_algorithms = vec!["HS256".to_owned()];
        claim_policy.require_exp = true;
        assert_eq!(
            violation(&bearer(&jwe), &claim_policy),
            Some("encrypted jwt claims cannot be inspected".to_owned())
        );

        let malformed = "eyJhbGciOiJIUzI1NiJ9!..c2ln".to_owned();
        assert_eq!(
            violation(&bearer(&malformed), &policy()),
            Some("jwt header is not valid base64url".to_owned())
        );
    }

    #[test]
    fn repeated_eyj_body_is_scanned_linearly() {
        let body = format!("{}.", "eyJ".repeat(300_000));
        let started = std::time::Instant::now();
        assert_eq!(
            violation_in_request(&HeaderMap::new(), None, body.as_bytes(), &policy()),
            None
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the repeated-marker scan is not linear: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_token_embedded_after_a_long_marker_run_is_still_rejected() {
        let hs = token("eyJhbGciOiJIUzI1NiJ9", "e30");
        let body = format!("{}{hs}", "eyJ".repeat(100));
        assert!(
            violation_in_request(&HeaderMap::new(), None, body.as_bytes(), &policy()).is_some()
        );
    }

    #[test]
    fn an_oversized_jwt_shaped_run_fails_closed() {
        let body = format!("{}.e30.c2ln", "eyJ".repeat(3_000));
        assert_eq!(
            violation_in_request(&HeaderMap::new(), None, body.as_bytes(), &policy()),
            Some("jwt is too large to inspect".to_owned())
        );
    }

    #[test]
    fn encoded_body_separators_are_inspected() {
        let hs = "eyJhbGciOiJIUzI1NiJ9.e30.c2ln";

        let mut form_headers = HeaderMap::new();
        form_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        assert!(
            violation_in_request(
                &form_headers,
                None,
                format!("access_token={}", hs.replace('.', "%2E")).as_bytes(),
                &policy()
            )
            .is_some()
        );

        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(
            violation_in_request(
                &json_headers,
                None,
                format!("{{\"access_token\":\"{}\"}}", hs.replace('.', "\\u002E")).as_bytes(),
                &policy()
            )
            .is_some()
        );
        assert!(
            violation_in_request(
                &json_headers,
                None,
                format!(
                    "{{\"access_token\":\"{}\",\"note\":\"x.y\"}}",
                    hs.replace('.', "\\u002E")
                )
                .as_bytes(),
                &policy()
            )
            .is_some()
        );

        let rs = "eyJhbGciOiJSUzI1NiJ9.e30.c2ln";
        assert_eq!(
            violation_in_request(
                &json_headers,
                None,
                format!("{{\"access_token\":\"{}\"}}", rs.replace('.', "\\u002E")).as_bytes(),
                &policy()
            ),
            None
        );
    }

    #[test]
    fn punctuation_interrupted_jwt_in_structured_fields_is_rejected_without_json_fp() {
        // Lenient base64 decoders (Node Buffer.from, PHP base64_decode) ignore
        // embedded punctuation like `,`, `(`, `)`, `[`, `]` inside a token.
        let punctuated = "eyJ,hbGciOiJIUzI1NiJ9.e30.c2ln";

        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {punctuated}")).unwrap(),
        );
        assert!(
            violation_in_request(&auth_headers, None, b"", &policy()).is_some(),
            "punctuated Bearer JWT must be rejected"
        );

        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("other=1; jwt={punctuated}; theme=dark")).unwrap(),
        );
        assert!(
            violation_in_request(&cookie_headers, None, b"", &policy()).is_some(),
            "punctuated Cookie JWT must be rejected"
        );

        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(
            violation_in_request(
                &json_headers,
                None,
                format!(r#"{{"token":"{punctuated}"}}"#).as_bytes(),
                &policy()
            )
            .is_some(),
            "punctuated JSON string JWT must be rejected"
        );

        // Benign multi-field JSON whose unrelated fields happen to contain
        // `eyJ` and two dots across separate values must NOT false-positive.
        assert_eq!(
            violation_in_request(
                &json_headers,
                None,
                br#"{"a":"eyJfoo","b":"1.2.3"}"#,
                &policy()
            ),
            None
        );
    }

    fn sign_hs(alg: &str, hmac_alg: hmac::Algorithm, payload_json: &str, secret: &[u8]) -> String {
        let header = encode(&format!(r#"{{"typ":"JWT","alg":"{alg}"}}"#));
        let payload = encode(payload_json);
        let signing_input = format!("{header}.{payload}");
        let tag = hmac::sign(&hmac::Key::new(hmac_alg, secret), signing_input.as_bytes());
        let sig = encode_b64url(tag.as_ref());
        format!("{signing_input}.{sig}")
    }

    fn encode_b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut output = String::new();
        for chunk in bytes.chunks(3) {
            let mut buffer = 0u32;
            for (index, byte) in chunk.iter().enumerate() {
                buffer |= u32::from(*byte) << (16 - index * 8);
            }
            for index in 0..4 {
                if index <= chunk.len() {
                    output.push(TABLE[((buffer >> (18 - index * 6)) & 0x3f) as usize] as char);
                }
            }
        }
        output
    }

    #[test]
    fn rejects_array_and_object_identity_claims_by_default() {
        let default = default_policy();
        let rs_hdr = encode(r#"{"typ":"JWT","alg":"RS256"}"#);

        // Sequelize `WHERE UserId IN (...)` array-ID gadget inside `data.id`
        let ids_880 = (1..=880)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let bulk_payload = format!(r#"{{"data":{{"id":[{ids_880}],"role":"customer"}},"bid":1}}"#);
        let bulk_jwt = token(&rs_hdr, &encode(&bulk_payload));
        assert!(
            violation(&bearer(&bulk_jwt), &default)
                .is_some_and(|reason| reason.contains("must be a scalar")),
            "880-id array gadget must be rejected under default policy"
        );

        for payload in [
            r#"{"sub":["admin","user"]}"#,
            r#"{"user_id":[1,2,3]}"#,
            r#"{"accountId":[10,20]}"#,
            r#"{"role":["admin"]}"#,
            r#"{"data":{"id":{"$ne":null}}}"#,
            r#"{"filter":{"$gt":0}}"#,
            r#"{"exp":[9999999999]}"#,
            r#"{"iss":{"host":"evil"}}"#,
        ] {
            let jwt = token(&rs_hdr, &encode(payload));
            assert!(
                violation(&bearer(&jwt), &default).is_some(),
                "expected rejection for payload {payload}"
            );
        }

        // Disabling `scalar_identity_claims` explicitly permits the payload.
        let mut disabled = default;
        disabled.scalar_identity_claims = false;
        assert_eq!(violation(&bearer(&bulk_jwt), &disabled), None);
    }

    #[test]
    fn allows_legitimate_scalar_and_oidc_jwt_claims_by_default() {
        let default = default_policy();
        let rs_hdr = encode(r#"{"typ":"JWT","alg":"RS256"}"#);

        for payload in [
            r#"{"data":{"id":100,"email":"alice@example.com","role":"customer"},"bid":1}"#,
            r#"{"iss":"https://auth.example","sub":"auth0|123","aud":["https://api","https://userinfo"],"iat":1700000000,"exp":1900000000,"roles":["admin","editor"],"groups":["eng"],"permissions":["read:users"],"realm_access":{"roles":["offline_access"]}}"#,
            r#"{"sub":"u1","user_id":"u1","email":"a@b.c","firebase":{"identities":{"email":["a@b.c"],"phone":["+15551234567"]},"sign_in_provider":"password"}}"#,
        ] {
            let jwt = token(&rs_hdr, &encode(payload));
            assert_eq!(
                violation(&bearer(&jwt), &default),
                None,
                "legitimate JWT payload must pass: {payload}"
            );
        }

        // Non-JSON generic JWS payload passes default-only guard.
        let generic_jws = token(&rs_hdr, &encode("plain text payload"));
        assert_eq!(violation(&bearer(&generic_jws), &default), None);

        // Long non-JWT text carrying `eyJ` and two dots does not false-positive.
        let benign_long = format!("eyJnotjson.{}.tail", "x".repeat(9000));
        assert_eq!(violation(&bearer(&benign_long), &default), None);

        // Oversized token with a genuine JWT header still fails closed.
        let oversized_jwt = format!("{rs_hdr}.{}.c2ln", "e".repeat(9000));
        assert_eq!(
            violation(&bearer(&oversized_jwt), &default),
            Some("jwt is too large to inspect".to_owned())
        );
    }

    #[test]
    fn detects_origin_public_key_hmac_confusion_across_formats() {
        // Synthetic PKCS#1 RSA public key (1024-bit modulus + e=65537).
        let n = vec![0xab; 128];
        let e = vec![0x01, 0x00, 0x01];
        let pkcs1_der = encode_rsa_pkcs1_der(&n, &e);
        let pkcs1_pem = encode_pem("RSA PUBLIC KEY", &pkcs1_der);
        let spki_der = wrap_rsa_pkcs1_in_spki(&pkcs1_der);
        let spki_pem = encode_pem("PUBLIC KEY", &spki_der);

        let observer = JwtOriginObserver::new();
        let origin = "127.0.0.1:3000|example.test";
        observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            pkcs1_pem.as_bytes(),
        );

        let default = default_policy();
        let payload = r#"{"data":{"id":1,"role":"admin"}}"#;

        // Forged HS256/HS384/HS512 using raw PEM, trimmed PEM, CRLF PEM, DER, and SPKI conversion.
        for (alg, hmac_alg, secret) in [
            ("HS256", hmac::HMAC_SHA256, pkcs1_pem.as_bytes()),
            ("HS384", hmac::HMAC_SHA384, pkcs1_pem.as_bytes()),
            ("HS512", hmac::HMAC_SHA512, pkcs1_pem.as_bytes()),
            ("HS256", hmac::HMAC_SHA256, pkcs1_pem.trim().as_bytes()),
            (
                "HS256",
                hmac::HMAC_SHA256,
                pkcs1_pem.replace('\n', "\r\n").as_bytes(),
            ),
            ("HS256", hmac::HMAC_SHA256, pkcs1_der.as_slice()),
            ("HS256", hmac::HMAC_SHA256, spki_pem.as_bytes()),
            ("HS256", hmac::HMAC_SHA256, spki_der.as_slice()),
        ] {
            let forged = sign_hs(alg, hmac_alg, payload, secret);
            assert!(
                violation_in_request_with_observer(
                    &bearer(&forged),
                    None,
                    b"",
                    &default,
                    Some((&observer, origin)),
                )
                .is_some_and(|r| r.contains("origin public key")),
                "expected public-key HMAC confusion detection for {alg}"
            );
        }

        // Legitimate HS256 signed with an unrelated secret is NOT rejected here
        // (no asymmetric JWT issuance observed yet).
        let legit_hs = sign_hs("HS256", hmac::HMAC_SHA256, payload, b"real-server-secret");
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&legit_hs),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            None
        );

        // Even when an explicit policy lists HS256, signing with the origin's
        // public key is still an unambiguous algorithm-confusion forgery.
        let mut explicit_dual = policy();
        explicit_dual.allowed_algorithms = vec!["RS256".to_owned(), "HS256".to_owned()];
        let forged = sign_hs("HS256", hmac::HMAC_SHA256, payload, pkcs1_pem.as_bytes());
        assert!(
            violation_in_request_with_observer(
                &bearer(&forged),
                None,
                b"",
                &explicit_dual,
                Some((&observer, origin)),
            )
            .is_some()
        );
    }

    #[test]
    fn detects_jwks_rsa_public_key_hmac_confusion() {
        let n = vec![0xc3; 128];
        let e = vec![0x01, 0x00, 0x01];
        let jwks = format!(
            r#"{{"keys":[{{"kty":"RSA","use":"sig","alg":"RS256","n":"{}","e":"{}"}}]}}"#,
            encode_b64url(&n),
            encode_b64url(&e)
        );
        let spki_pem = encode_pem(
            "PUBLIC KEY",
            &wrap_rsa_pkcs1_in_spki(&encode_rsa_pkcs1_der(&n, &e)),
        );

        let observer = JwtOriginObserver::new();
        let origin = "127.0.0.1:3000|jwks.test";
        observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            jwks.as_bytes(),
        );

        let forged = sign_hs(
            "HS256",
            hmac::HMAC_SHA256,
            r#"{"sub":"admin"}"#,
            spki_pem.as_bytes(),
        );
        assert!(
            violation_in_request_with_observer(
                &bearer(&forged),
                None,
                b"",
                &default_policy(),
                Some((&observer, origin)),
            )
            .is_some_and(|r| r.contains("origin public key"))
        );
    }

    #[test]
    fn detects_asymmetric_to_symmetric_downgrade_and_resists_reflection_poisoning() {
        let observer = JwtOriginObserver::new();
        let origin = "127.0.0.1:3000|app.test";
        let other_origin = "127.0.0.1:3000|other.test";
        let rs_jwt = token(
            &encode(r#"{"typ":"JWT","alg":"RS256"}"#),
            &encode(r#"{"data":{"id":1,"role":"admin"}}"#),
        );
        let login_body = format!(r#"{{"authentication":{{"token":"{rs_jwt}"}}}}"#);
        observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            login_body.as_bytes(),
        );

        let hs_jwt = sign_hs(
            "HS256",
            hmac::HMAC_SHA256,
            r#"{"data":{"id":1,"role":"admin"}}"#,
            b"unknown-offline-key",
        );

        // Downgrade on the asymmetric origin is blocked.
        assert!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &default_policy(),
                Some((&observer, origin)),
            )
            .is_some_and(|r| r.contains("asymmetric origin"))
        );

        // Other origins remain isolated.
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &default_policy(),
                Some((&observer, other_origin)),
            ),
            None
        );

        // Reflection poisoning: echoing the client's HS256 token back in a 200
        // body must NOT mark the origin as a symmetric issuer.
        let echo_body = format!(r#"{{"echo":"{hs_jwt}"}}"#);
        observer.observe_response(
            origin,
            StatusCode::OK,
            &bearer(&hs_jwt),
            None,
            b"",
            &HeaderMap::new(),
            echo_body.as_bytes(),
        );
        assert!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &default_policy(),
                Some((&observer, origin)),
            )
            .is_some(),
            "reflected HS256 token must not poison origin symmetric state"
        );

        // Non-2xx error responses must not mark the origin as symmetric either.
        let fresh_hs = sign_hs(
            "HS256",
            hmac::HMAC_SHA256,
            r#"{"sub":"other"}"#,
            b"legit-hmac-key",
        );
        observer.observe_response(
            origin,
            StatusCode::UNAUTHORIZED,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            format!(r#"{{"token":"{fresh_hs}"}}"#).as_bytes(),
        );
        assert!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &default_policy(),
                Some((&observer, origin)),
            )
            .is_some()
        );

        // Genuine origin-issued HS256 in a 200 Set-Cookie marks a dual-alg app
        // and allows unrelated HS256 tokens.
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            http::header::SET_COOKIE,
            HeaderValue::from_str(&format!("session={fresh_hs}; HttpOnly")).unwrap(),
        );
        observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &resp_headers,
            b"",
        );
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &default_policy(),
                Some((&observer, origin)),
            ),
            None
        );

        // Opting out of `algorithm_confusion` disables the check.
        let mut off = default_policy();
        off.algorithm_confusion = false;
        let fresh_observer = JwtOriginObserver::new();
        fresh_observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            login_body.as_bytes(),
        );
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&hs_jwt),
                None,
                b"",
                &off,
                Some((&fresh_observer, origin)),
            ),
            None
        );
    }

    #[test]
    fn observer_caps_tracked_origins() {
        let observer = JwtOriginObserver::new();
        let rs_jwt = token(
            &encode(r#"{"typ":"JWT","alg":"RS256"}"#),
            &encode(r#"{"sub":"u1"}"#),
        );
        let body = format!(r#"{{"token":"{rs_jwt}"}}"#);
        for idx in 0..(MAX_OBSERVED_ORIGINS + 16) {
            observer.observe_response(
                &format!("127.0.0.1:3000|host-{idx}.test"),
                StatusCode::OK,
                &HeaderMap::new(),
                None,
                b"",
                &HeaderMap::new(),
                body.as_bytes(),
            );
        }
        let origins = observer.origins.lock().unwrap();
        assert!(origins.len() <= MAX_OBSERVED_ORIGINS);
    }

    #[test]
    fn default_mode_closes_oversized_header_and_lenient_base64_bypasses() {
        let n = vec![0xab; 128];
        let e = vec![0x01, 0x00, 0x01];
        let pkcs1_pem = encode_pem("RSA PUBLIC KEY", &encode_rsa_pkcs1_der(&n, &e));

        let observer = JwtOriginObserver::new();
        let origin = "127.0.0.1:3000|juice.test";
        observer.observe_response(
            origin,
            StatusCode::OK,
            &HeaderMap::new(),
            None,
            b"",
            &HeaderMap::new(),
            pkcs1_pem.as_bytes(),
        );

        let default = default_policy();
        let payload_json = r#"{"data":{"id":1,"email":"admin@juice-sh.op","role":"admin"}}"#;
        let payload_b64 = encode(payload_json);

        let sign_custom = |hdr_json: &str| {
            let hdr_b64 = encode(hdr_json);
            let signing = format!("{hdr_b64}.{payload_b64}");
            let tag = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, pkcs1_pem.as_bytes()),
                signing.as_bytes(),
            );
            format!("{signing}.{}", encode_b64url(tag.as_ref()))
        };

        // 1. Exact ARTEX Finding #5 reproduction: 6 KB `kid` padding (~8,048 B header).
        let artex_6kb = sign_custom(&format!(
            r#"{{"kid":"{}","alg":"HS256","typ":"JWT"}}"#,
            "A".repeat(6000)
        ));
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&artex_6kb),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is too large to inspect".to_owned()),
            "6KB kid padded HS256 token must fail closed under default policy"
        );

        // 2. Massive 15 KB `kid` header exceeding MAX_TOKEN_BYTES (8192 B).
        let artex_15kb = sign_custom(&format!(
            r#"{{"kid":"{}","alg":"HS256","typ":"JWT"}}"#,
            "A".repeat(15000)
        ));
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&artex_15kb),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is too large to inspect".to_owned()),
            "15KB kid header must fail closed even when exceeding MAX_TOKEN_BYTES"
        );

        // 3. Oversized header with arbitrary non-registered first key (`"x"`).
        let custom_key_6kb = sign_custom(&format!(
            r#"{{"x":"{}","alg":"HS256","typ":"JWT"}}"#,
            "B".repeat(6000)
        ));
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&custom_key_6kb),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is too large to inspect".to_owned()),
            "arbitrary leading key padding must also fail closed"
        );
        // Same 6KB padded token in Cookie / JSON body must also fail closed.
        let mut cookie_hdr = HeaderMap::new();
        cookie_hdr.insert(
            http::header::COOKIE,
            HeaderValue::from_str(&format!("token={custom_key_6kb}")).unwrap(),
        );
        assert_eq!(
            violation_in_request_with_observer(
                &cookie_hdr,
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is too large to inspect".to_owned())
        );

        // 4. Leading-whitespace & BOM-prefixed oversized header (not starting with `eyJ`).
        let ws_6kb = sign_custom(&format!(
            "  {{\"kid\":\"{}\",\"alg\":\"HS256\"}}",
            "C".repeat(6000)
        ));
        assert!(!ws_6kb.starts_with("eyJ"));
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&ws_6kb),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is too large to inspect".to_owned()),
            "whitespace-prefixed oversized JWT header must fail closed"
        );

        // 5. Medium padded header (~2 KB, inside the 4 KiB default inspect bound):
        // forged HS256 is decoded and caught by HMAC verification, while a
        // legitimate RS256 token with a ~2 KB `x5c` cert passes cleanly.
        let medium_forged = sign_custom(&format!(
            r#"{{"kid":"{}","alg":"HS256","typ":"JWT"}}"#,
            "D".repeat(1500)
        ));
        assert!(
            violation_in_request_with_observer(
                &bearer(&medium_forged),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            )
            .is_some_and(|r| r.contains("origin public key")),
            "2KB padded forged HS256 must be decoded and caught by HMAC check"
        );
        let legit_x5c_rs256 = token(
            &encode(&format!(
                r#"{{"alg":"RS256","typ":"JWT","x5c":["{}"]}}"#,
                "M".repeat(1800)
            )),
            &payload_b64,
        );
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&legit_x5c_rs256),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            None,
            "legitimate RS256 token with 1.8KB x5c header must remain allowed under default policy"
        );

        // 6. Punctuation-smuggled base64url header (Node Buffer.from bypass)
        // must fail closed under default mode when paired with a JSON payload.
        let punctuated = format!("eyJ,hbGciOiJIUzI1NiJ9.{payload_b64}.c2ln");
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&punctuated),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is not valid base64url".to_owned()),
            "lenient-base64 punctuated header must fail closed under default policy"
        );

        // 7. Deeply nested JSON inside a small JWT header (e.g. 18 nested arrays)
        // must fail closed under default mode instead of skipping algorithm-confusion checks.
        let deep_forged = sign_custom(&format!(
            "{{\"pad\":{}1{},\"alg\":\"HS256\",\"typ\":\"JWT\"}}",
            "[".repeat(18),
            "]".repeat(18)
        ));
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&deep_forged),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt header is nested too deeply to inspect".to_owned()),
            "deeply nested JWT header must fail closed under default policy"
        );

        // 8. Punctuation-smuggled base64url payload after a valid JWT header
        // must fail closed under default mode instead of bypassing scalar_identity_claims.
        let valid_rs_hdr = encode(r#"{"alg":"RS256","typ":"JWT"}"#);
        let punctuated_payload = format!("{}!", encode(r#"{"data":{"id":[1,2]}}"#));
        let punctuated_body_jwt = format!("{valid_rs_hdr}.{punctuated_payload}.c2ln");
        assert_eq!(
            violation_in_request_with_observer(
                &bearer(&punctuated_body_jwt),
                None,
                b"",
                &default,
                Some((&observer, origin)),
            ),
            Some("jwt payload is not valid base64url".to_owned()),
            "lenient-base64 punctuated payload must fail closed under default policy"
        );
    }
}
