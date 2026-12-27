use std::sync::{Arc, Mutex, PoisonError};

use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE};
use http::request::Parts;

use super::{
    config::{Policy, ReuseAction},
    metrics::bump,
    token::{self, Invalid, MASKED_BODY_LEN, MAX_PREFIX_BYTES, Parsed, TokenPurpose},
};
use crate::{client_ip::ClientSource, metrics::Metrics, protection::ProtectionState};

pub(crate) const SCAN_BYTES: usize = 32768;
const MAX_CANDIDATES: usize = 16;
const BODY_BYTES: usize = 8192;
const MAX_MASKED_BYTES: usize = MAX_PREFIX_BYTES + MASKED_BODY_LEN;

struct Cached {
    raw: [u8; MAX_MASKED_BYTES],
    len: u8,
    result: Option<(u64, TokenPurpose)>,
    unavailable: bool,
}

struct JwtCached {
    raw: Vec<u8>,
    result: Option<u64>,
    unavailable: bool,
}

struct Evidence {
    id: String,
    age: u64,
    location: &'static str,
    credential: bool,
}

struct State {
    remaining: usize,
    candidates: Vec<Cached>,
    jwt_candidates: Vec<JwtCached>,
    incomplete: u8,
    contexts: u8,
    request_minute: Option<u64>,
    evidence: Option<Evidence>,
    runtime: Arc<super::Runtime>,
    site: [u8; 16],
    site_index: usize,
    token_prefix: [u8; MAX_PREFIX_BYTES],
    token_prefix_len: u8,
    token_len: usize,
    name: String,
    source: ClientSource,
    source_key: std::net::IpAddr,
    metrics: Arc<Metrics>,
    protection: Arc<ProtectionState>,
    block: bool,
    occurrence_is_block: bool,
    occurrence_blocked: bool,
    reuse_action: ReuseAction,
    _inspection: Option<crate::proxy::server::InspectionGuard>,
}

impl State {
    fn incomplete(&mut self, reason: usize) {
        self.incomplete |= 1 << reason;
    }

    fn prefix(&self) -> &[u8] {
        &self.token_prefix[..usize::from(self.token_prefix_len)]
    }

    fn verify(&mut self, raw: &[u8]) -> (Option<(u64, TokenPurpose)>, bool) {
        if let Some(prior) = self
            .candidates
            .iter()
            .find(|prior| &prior.raw[..usize::from(prior.len)] == raw)
        {
            return (prior.result, prior.unavailable);
        }
        if self.candidates.len() + self.jwt_candidates.len() >= MAX_CANDIDATES {
            self.incomplete(1);
            return (None, false);
        }
        if raw.len() != self.token_len || raw.len() > MAX_MASKED_BYTES {
            return (None, false);
        }
        let mut cached = Cached {
            raw: [0; MAX_MASKED_BYTES],
            len: raw.len() as u8,
            result: None,
            unavailable: false,
        };
        cached.raw[..raw.len()].copy_from_slice(raw);
        let result = match Parsed::parse(raw, self.prefix()) {
            Err(reason) => Err(reason),
            Ok(parsed) => {
                if !self.runtime.verification_quota() {
                    self.incomplete(4);
                    cached.unavailable = true;
                    self.candidates.push(cached);
                    return (None, true);
                }
                match self.runtime.key() {
                    Some(key) => key.verify_purpose(&parsed, self.site, self.runtime.elapsed()),
                    None => Err(Invalid::Mac),
                }
            }
        };
        match result {
            Ok(verified) => cached.result = Some(verified),
            Err(reason) => bump(
                &self.metrics.decoys.invalid[match reason {
                    Invalid::Syntax => 0,
                    Invalid::Mac => 1,
                    Invalid::Expired => 2,
                    Invalid::Scope => 3,
                }],
            ),
        }
        let result = cached.result;
        self.candidates.push(cached);
        (result, false)
    }

    fn verify_jwt(&mut self, raw: &[u8]) -> (Option<u64>, bool) {
        if let Some(prior) = self
            .jwt_candidates
            .iter()
            .find(|prior| prior.raw.as_slice() == raw)
        {
            return (prior.result, prior.unavailable);
        }
        if self.candidates.len() + self.jwt_candidates.len() >= MAX_CANDIDATES {
            self.incomplete(1);
            return (None, false);
        }
        let mut cached = JwtCached {
            raw: raw.to_vec(),
            result: None,
            unavailable: false,
        };
        if raw.len() > token::JWT_MAX_BYTES || !raw.starts_with(b"eyJ") {
            return (None, false);
        }
        if !self.runtime.verification_quota() {
            self.incomplete(4);
            cached.unavailable = true;
            self.jwt_candidates.push(cached);
            return (None, true);
        }
        match self.runtime.verify_jwt(raw, self.site) {
            Ok(age) => cached.result = Some(age),
            Err(reason) => bump(
                &self.metrics.decoys.invalid[match reason {
                    Invalid::Syntax => 0,
                    Invalid::Mac => 1,
                    Invalid::Expired => 2,
                    Invalid::Scope => 3,
                }],
            ),
        }
        let result = cached.result;
        self.jwt_candidates.push(cached);
        (result, false)
    }

    fn evidence(&mut self, raw: &[u8], age: u64, location: &'static str, credential: bool) {
        self.metrics.decoys.last_reuse.store(
            super::metrics::now_unix(),
            std::sync::atomic::Ordering::Relaxed,
        );
        if credential {
            self.metrics
                .observations
                .credential_id(self.request_minute, &token::id(raw));
        }
        self.contexts |= if credential { 1 } else { 2 };
        if self.evidence.is_none()
            || credential && self.evidence.as_ref().is_some_and(|e| !e.credential)
        {
            self.evidence = Some(Evidence {
                id: token::id(raw),
                age,
                location,
                credential,
            });
        }
    }

    fn raw(&mut self, bytes: &[u8], location: &'static str) {
        let count = bytes.len().min(self.remaining);
        if count < bytes.len() {
            self.incomplete(0);
        }
        self.remaining -= count;
        let bytes = &bytes[..count];
        let plen = usize::from(self.token_prefix_len);
        let prefix = self.token_prefix;
        let prefix = &prefix[..plen];
        let mut start = 0;
        while plen > 0 && start + self.token_len <= bytes.len() {
            let Some(offset) = bytes[start..].windows(plen).position(|s| s == prefix) else {
                break;
            };
            let index = start + offset;
            if index + self.token_len > bytes.len() {
                break;
            }
            let candidate = &bytes[index..index + self.token_len];
            if let (Some((age, _)), _) = self.verify(candidate) {
                self.evidence(candidate, age, location, false);
                start = index + self.token_len;
            } else {
                start = index + 1;
            }
        }
        let mut start = 0;
        let mut next_dot: Option<usize> = None;
        while start + 3 <= bytes.len() {
            let Some(offset) = bytes[start..].windows(3).position(|s| s == b"eyJ") else {
                break;
            };
            let index = start + offset;
            if next_dot.is_none_or(|dot| dot <= index) {
                next_dot = bytes[index..]
                    .iter()
                    .position(|&byte| byte == b'.')
                    .map(|dot| index + dot);
            }
            let Some(dot) = next_dot else {
                break;
            };
            if dot - index >= token::JWT_MAX_BYTES {
                start = dot.saturating_sub(token::JWT_MAX_BYTES - 1);
                continue;
            }
            let Some(end) = token::jwt_end(&bytes[index..]) else {
                start = index + 3;
                continue;
            };
            let candidate = &bytes[index..index + end];
            if let (Some(age), _) = self.verify_jwt(candidate) {
                self.evidence(candidate, age, location, false);
                start = index + end;
            } else {
                start = index + 3;
            }
        }
    }

    fn text(&mut self, bytes: &[u8], location: &'static str) {
        let count = bytes.len().min(self.remaining);
        if count < bytes.len() {
            self.incomplete(0);
        }
        let bytes = &bytes[..count];
        self.raw(bytes, location);
        self.normalized(bytes, location);
        if count == 0 {
            return;
        }
        let mut prior = std::borrow::Cow::Borrowed(bytes);
        for _ in 0..2 {
            if self.remaining == 0 {
                self.incomplete(0);
                break;
            }
            let limit = prior.len().min(self.remaining);
            let Some(decoded) = percent_bytes(&prior[..limit]) else {
                break;
            };
            self.raw(&decoded, location);
            self.normalized(&decoded, location);
            prior = std::borrow::Cow::Owned(decoded);
        }
    }

    fn normalized(&mut self, bytes: &[u8], location: &'static str) {
        if location == "path"
            && self.remaining > 0
            && let Ok(path) = std::str::from_utf8(bytes)
            && let Some(normalized) = crate::decoding::normalize_path(path)
            && normalized != path
        {
            self.raw(normalized.as_bytes(), location);
        }
    }
}

fn percent_bytes(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'%') {
        return None;
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let mut decoded = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut changed = false;
    while index < input.len() {
        if input[index] == b'%'
            && index + 2 < input.len()
            && let (Some(high), Some(low)) = (digit(input[index + 1]), digit(input[index + 2]))
        {
            decoded.push(high * 16 + low);
            index += 3;
            changed = true;
        } else {
            decoded.push(input[index]);
            index += 1;
        }
    }
    changed.then_some(decoded)
}

impl Drop for State {
    fn drop(&mut self) {
        for index in 0..7 {
            if self.incomplete & (1 << index) != 0 {
                bump(&self.metrics.decoys.incomplete[index]);
            }
        }
        for index in 0..2 {
            if self.contexts & (1 << index) != 0 {
                bump(&self.metrics.decoys.reuse[index]);
                if let Some(minute) = self.request_minute {
                    self.metrics.observations.count(
                        minute,
                        if index == 0 {
                            crate::observations::Count::DecoyCredential
                        } else {
                            crate::observations::Count::DecoyOccurrence
                        },
                    );
                }
            }
        }
        let Some(evidence) = &self.evidence else {
            return;
        };
        let blocked = if evidence.credential {
            self.block
        } else {
            self.occurrence_blocked
        };
        let action = if evidence.credential {
            self.reuse_action.as_str()
        } else if self.occurrence_blocked || self.occurrence_is_block {
            "BLOCK"
        } else {
            "LOG"
        };
        self.metrics
            .observations
            .decoy_detail(crate::observations::DecoyDetail {
                site: &self.name,
                credential_id: &evidence.id,
                context: if evidence.credential {
                    crate::console::model::DecoyContext::Credential
                } else {
                    crate::console::model::DecoyContext::Occurrence
                },
                age_seconds: Some(evidence.age),
                lure: None,
                template: None,
                source: self.source,
                blocked,
                incomplete: self.incomplete != 0,
            });
        if !self.runtime.log_quota(1) || !self.protection.decoy_reuse_log(self.source_key) {
            bump(&self.metrics.decoys.suppressed[1]);
            return;
        }
        tracing::info!(
            site=%self.name,
            token_id=%evidence.id,
            client=%self.source.client_ip,
            peer=%self.source.peer,
            age_seconds=evidence.age,
            context=if evidence.credential {"credential"} else {"occurrence"},
            location=evidence.location,
            action=action,
            enforced=blocked,
            incomplete=self.incomplete!=0,
            "decoy credential returned"
        );
    }
}

#[derive(Clone)]
pub(crate) struct Observation(Arc<Mutex<State>>);

pub(crate) struct Reclaim(std::sync::Weak<Mutex<State>>);

impl Reclaim {
    pub(crate) fn release(&self) -> bool {
        let Some(observation) = self.0.upgrade() else {
            return false;
        };
        let (scratch, candidates) = {
            let mut state = observation.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(scratch) = state._inspection.take() else {
                return false;
            };
            state.incomplete(6);
            state.remaining = 0;
            (scratch, std::mem::take(&mut state.candidates))
        };
        drop(candidates);
        drop(scratch);
        true
    }
}

impl Observation {
    pub(crate) fn reclaimer(&self) -> Reclaim {
        Reclaim(Arc::downgrade(&self.0))
    }

    /// Release the synchronous head-scan scratch reservation once `head()` has
    /// finished so stalled request bodies on non-owned decoy paths do not pin
    /// 32 KiB of the process-wide `InspectionBudget` before any body bytes
    /// arrive.
    pub(crate) fn release_pre_body_reservation(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(guard) = state._inspection.as_mut() {
            guard.shrink_to(0);
        }
    }

    pub(crate) fn new(
        policy: &Policy,
        site_index: usize,
        source: ClientSource,
        key: std::net::IpAddr,
        metrics: Arc<Metrics>,
        protection: Arc<ProtectionState>,
        inspection: Option<crate::proxy::server::InspectionGuard>,
    ) -> Self {
        let site = &policy.sites[site_index];
        let mut token_prefix = [0u8; MAX_PREFIX_BYTES];
        let prefix_bytes = site.token_prefix.as_bytes();
        let prefix_len = prefix_bytes.len().min(MAX_PREFIX_BYTES);
        token_prefix[..prefix_len].copy_from_slice(&prefix_bytes[..prefix_len]);
        Self(Arc::new(Mutex::new(State {
            remaining: SCAN_BYTES,
            candidates: Vec::with_capacity(MAX_CANDIDATES),
            jwt_candidates: Vec::new(),
            incomplete: 0,
            contexts: 0,
            request_minute: crate::observations::request_minute(),
            evidence: None,
            runtime: Arc::clone(&policy.runtime),
            site: site.id,
            site_index,
            token_prefix,
            token_prefix_len: prefix_len as u8,
            token_len: prefix_len + MASKED_BODY_LEN,
            name: site.name.clone(),
            source,
            source_key: key,
            metrics,
            protection,
            block: policy.block_reuse,
            occurrence_is_block: policy.on_occurrence == super::config::OccurrenceAction::Block,
            occurrence_blocked: false,
            reuse_action: policy.on_reuse,
            _inspection: inspection,
        })))
    }

    pub(crate) fn credential(&self, parts: &Parts) -> (Option<TokenPurpose>, bool) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let auth = parts
            .headers
            .get_all(AUTHORIZATION)
            .iter()
            .collect::<Vec<_>>();
        let keys = parts
            .headers
            .get_all("x-api-key")
            .iter()
            .collect::<Vec<_>>();
        if auth.len() > 1 || keys.len() > 1 || !auth.is_empty() && !keys.is_empty() {
            state.incomplete(5);
            return (None, false);
        }
        let (value, bearer) = match (auth.first(), keys.first()) {
            (Some(value), None) => (*value, true),
            (None, Some(value)) => (*value, false),
            _ => return (None, false),
        };
        if value.as_bytes().len() > 512 {
            state.incomplete(0);
            return (None, false);
        }
        let value = value.as_bytes();
        let first = value
            .iter()
            .position(|byte| !matches!(*byte, b' ' | b'\t'))
            .unwrap_or(value.len());
        let last = value
            .iter()
            .rposition(|byte| !matches!(*byte, b' ' | b'\t'))
            .map_or(first, |index| index + 1);
        let value = &value[first..last];
        state.remaining = state.remaining.saturating_sub(value.len());
        let raw = if bearer {
            if value.len() < 7 || !value[..6].eq_ignore_ascii_case(b"Bearer") {
                return (None, false);
            }
            let rest = &value[6..];
            let ws = rest
                .iter()
                .position(|byte| !matches!(*byte, b' ' | b'\t'))
                .unwrap_or(rest.len());
            if ws == 0 || ws == rest.len() {
                return (None, false);
            }
            &rest[ws..]
        } else {
            value
        };
        let jwt = raw.starts_with(b"eyJ");
        if jwt {
            if raw.len() > token::JWT_MAX_BYTES {
                state.incomplete(0);
                return (None, false);
            }
        } else if raw.len() != state.token_len || Parsed::parse(raw, state.prefix()).is_err() {
            return (None, false);
        }
        let (verified, unavailable) = if jwt {
            let (age, unavail) = state.verify_jwt(raw);
            (age.map(|age| (age, TokenPurpose::Credential)), unavail)
        } else {
            state.verify(raw)
        };
        if let Some((age, purpose)) = verified {
            state.evidence(raw, age, "authentication", true);
            return (Some(purpose), unavailable);
        }
        (None, unavailable)
    }

    /// Return `Some(site_index)` when a verified Kunato masked token or
    /// standing JWT was presented in a CORS-immune custom authentication
    /// header (`Authorization` or `X-Api-Key`), allowing cross-IP Tier-2
    /// coupling even when replayed on a real origin route.
    pub(crate) fn origin_auth_engagement(&self) -> Option<usize> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .evidence
            .as_ref()
            .is_some_and(|e| matches!(e.location, "authentication" | "basic"))
            .then_some(state.site_index)
    }

    /// True when the request carried a valid credential outside a qualified
    /// sink presentation. `on_occurrence: BLOCK` uses this after body
    /// observation; the default stays passive.
    pub(crate) fn occurrence_block(&self) -> bool {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .evidence
            .as_ref()
            .is_some_and(|evidence| !evidence.credential)
    }

    pub(crate) fn mark_occurrence_blocked(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.occurrence_blocked = true;
    }

    pub(crate) fn head(&self, parts: &Parts) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let credential = state.contexts & 1 != 0;
        for name in ["authorization", "x-api-key"] {
            if credential {
                continue;
            }
            for value in parts.headers.get_all(name) {
                state.text(value.as_bytes(), "authentication");
                if name == "authorization"
                    && let Ok(value) = value.to_str()
                    && value.len() <= 1030
                    && value
                        .get(..6)
                        .is_some_and(|s| s.eq_ignore_ascii_case("Basic "))
                {
                    let encoded = &value[6..];
                    if encoded.len() <= 1024
                        && state.remaining >= encoded.len()
                        && let Some(decoded) = crate::acme::base64::decode_standard(encoded)
                    {
                        state.text(&decoded, "basic");
                    }
                }
            }
        }
        state.text(parts.uri.path().as_bytes(), "path");
        if let Some(query) = parts.uri.query() {
            state.text(query.as_bytes(), "query");
        }
        for value in parts.headers.get_all(COOKIE) {
            state.text(value.as_bytes(), "cookie");
        }
        for (name, value) in &parts.headers {
            if !matches!(name.as_str(), "authorization" | "x-api-key" | "cookie") {
                state.text(value.as_bytes(), "header");
            }
        }
    }

    pub(crate) fn body(
        &self,
        bytes: &[u8],
        headers: &http::HeaderMap,
        decoded_available: bool,
        truncated: bool,
    ) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !decoded_available {
            state.incomplete(3);
            return;
        }
        if bytes.len() > BODY_BYTES || truncated {
            state.incomplete(2);
        }
        let prefix = &bytes[..bytes.len().min(BODY_BYTES).min(state.remaining)];
        if prefix.len() < bytes.len().min(BODY_BYTES) {
            state.incomplete(0);
        }
        if crate::decoding::uninspectable_charset(headers, prefix).is_some() {
            state.incomplete(3);
            return;
        }
        if crate::upload::is_multipart(headers) {
            let content_type = headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let Ok(boundaries) = crate::decoding::multipart_boundaries(content_type) else {
                state.incomplete(3);
                state.text(prefix, "body");
                return;
            };
            let mut any_parsed = false;
            for boundary in boundaries {
                let Some(parts) = crate::decoding::multipart_parts(bytes, &boundary) else {
                    state.incomplete(2);
                    continue;
                };
                any_parsed = true;
                let mut part_budget = BODY_BYTES;
                for part in parts {
                    if part_budget == 0 {
                        state.incomplete(2);
                        break;
                    }
                    let hdr_len = part.headers.len().min(part_budget);
                    if hdr_len < part.headers.len() {
                        state.incomplete(2);
                    }
                    state.text(&part.headers[..hdr_len], "body");
                    part_budget = part_budget.saturating_sub(hdr_len);
                    if !part.has_filename() && part_budget > 0 {
                        let val_len = part.value.len().min(part_budget);
                        if val_len < part.value.len() {
                            state.incomplete(2);
                        }
                        state.text(&part.value[..val_len], "body");
                        part_budget = part_budget.saturating_sub(val_len);
                    }
                }
            }
            if !any_parsed {
                state.text(prefix, "body");
            }
            return;
        }
        state.text(prefix, "body");
        let is_json = headers
            .get(CONTENT_TYPE)
            .and_then(|s| s.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(|s| s.trim().to_ascii_lowercase())
            .is_some_and(|s| s == "application/json" || s == "text/json" || s.ends_with("+json"));
        if is_json {
            if state.remaining == 0 {
                state.incomplete(0);
            } else if let Some(decoded) = crate::decoding::decode_body_format(prefix, headers) {
                state.text(&decoded[..decoded.len().min(BODY_BYTES)], "body");
            } else if prefix.contains(&b'\\') {
                state.incomplete(3);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue, Request};
    use std::net::{IpAddr, Ipv4Addr};

    fn test_config() -> crate::config::CompiledConfig {
        crate::config::parse(
            "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
allowed_hosts: [blog.example.com]
decoys:
  enabled: true
  on_occurrence: BLOCK
  sites:
    - name: blog
      origin: https://blog.example.com
      sink: /api/v1/storage/list
      token_prefix: aa_aa_
      presets: [dotenv]
",
        )
        .expect("config")
    }

    fn make_obs(cfg: &crate::config::CompiledConfig) -> (Observation, Arc<Metrics>) {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let source = ClientSource {
            client_ip: ip,
            peer: std::net::SocketAddr::new(ip, 12345),
        };
        let metrics = Arc::new(Metrics::new());
        let protection = Arc::new(ProtectionState::new());
        let obs = Observation::new(
            &cfg.decoys,
            0,
            source,
            ip,
            Arc::clone(&metrics),
            protection,
            None,
        );
        (obs, metrics)
    }

    #[test]
    fn eyj_prefix_and_overlapping_prefix_never_blind_detection_and_dotless_eyj_is_linear() {
        let cfg = test_config();
        let site = &cfg.decoys.sites[0];
        let jwt = cfg
            .decoys
            .runtime
            .mint_jwt_stable(site.id, token::JWT_WINDOW_SECONDS, &site.backstory.host)
            .expect("jwt");
        let tok = cfg
            .decoys
            .runtime
            .mint_stable(&site.token_prefix, site.id, 3600)
            .expect("token");

        // Leading eyJ across query, cookie, and JSON body must never skip the real JWT.
        for uri in [
            format!("/search?x=eyJ&tok={jwt}"),
            format!("/search?eyJfoo{jwt}"),
        ] {
            let (obs, _) = make_obs(&cfg);
            let (parts, ()) = Request::builder().uri(&uri).body(()).unwrap().into_parts();
            obs.head(&parts);
            assert!(obs.occurrence_block(), "JWT missed in uri={uri}");
        }

        // Base64 JSON cookie before auth=<jwt> must not blind JWT detection.
        let (obs, _) = make_obs(&cfg);
        let (parts, ()) = Request::builder()
            .uri("/api")
            .header(
                COOKIE,
                format!("prefs=eyJ0aGVtZSI6ImRhcmsifQ==; auth={jwt}"),
            )
            .body(())
            .unwrap()
            .into_parts();
        obs.head(&parts);
        assert!(obs.occurrence_block(), "JWT missed in cookie after eyJ");

        // Self-overlapping prefix `aa_aa_` right before real `aa_aa_<43>` must still verify.
        let (obs, _) = make_obs(&cfg);
        let (parts, ()) = Request::builder()
            .uri(format!("/api?k=aa_aa_{tok}"))
            .body(())
            .unwrap()
            .into_parts();
        obs.head(&parts);
        assert!(obs.occurrence_block(), "overlapping prefix skipped token");

        // 32 KiB header of repeated "eyJ" with no dots completes linearly with zero matches.
        let (obs, _) = make_obs(&cfg);
        let huge = "eyJ".repeat(10_666);
        let (parts, ()) = Request::builder()
            .uri("/api")
            .header("x-pad", huge)
            .body(())
            .unwrap()
            .into_parts();
        obs.head(&parts);
        assert!(!obs.occurrence_block());
    }

    #[test]
    fn multipart_over_8kib_mixed_case_json_and_multi_space_bearer_are_detected() {
        let cfg = test_config();
        let site = &cfg.decoys.sites[0];
        let tok = cfg
            .decoys
            .runtime
            .mint_stable(&site.token_prefix, site.id, 3600)
            .expect("token");

        // Multipart body > 8192 bytes with token in Part 1 must be detected.
        let boundary = "----KunatoTestBoundary";
        let pad = "x".repeat(9000);
        let mp_body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"api_key\"\r\n\r\n{tok}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{pad}\r\n\
             --{boundary}--\r\n"
        );
        assert!(mp_body.len() > BODY_BYTES);
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(&format!("multipart/form-data; boundary={boundary}")).unwrap(),
        );
        let (obs, _) = make_obs(&cfg);
        obs.body(mp_body.as_bytes(), &headers, true, false);
        assert!(obs.occurrence_block(), "token missed in >8KiB multipart");

        // Mixed-case / padded Content-Type JSON with \uXXXX escaped prefix must be detected.
        let escaped_tok = format!("\\u0061{}", &tok[1..]);
        let json_body = format!(r#"{{"token":"{escaped_tok}"}}"#);
        let mut json_headers = HeaderMap::new();
        json_headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("Application/JSON ; charset=utf-8"),
        );
        let (obs, _) = make_obs(&cfg);
        obs.body(json_body.as_bytes(), &json_headers, true, false);
        assert!(
            obs.occurrence_block(),
            "escaped token missed with mixed-case JSON Content-Type"
        );

        // Multiple spaces after Bearer scheme are accepted by credential().
        let (obs, _) = make_obs(&cfg);
        let (parts, ()) = Request::builder()
            .uri("/api/v1/storage/list")
            .header(AUTHORIZATION, format!("BEARER   \t{tok}"))
            .body(())
            .unwrap()
            .into_parts();
        let (purpose, unavailable) = obs.credential(&parts);
        assert!(!unavailable);
        assert_eq!(purpose, Some(TokenPurpose::Credential));
    }
}
