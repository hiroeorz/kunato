//! Bounded session-country tracking. A session is identified only by a
//! configured cookie's hashed value; the raw cookie is never retained.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use aws_lc_rs::digest::{Context, SHA256};
use http::HeaderMap;
use http::header::SET_COOKIE;

use crate::config::SessionConfig;
use crate::geoip::CountryCode;

const SHARD_COUNT: usize = 16;
const MAX_SEEN_COUNTRIES: usize = 8;
const MAX_TAINT_SCORED_IPS: usize = 64;
const MAX_COOKIE_VALUE_BYTES: usize = 4096;

#[derive(Debug)]
pub(crate) struct SessionEvidence {
    pub(crate) from: CountryCode,
    pub(crate) to: CountryCode,
    pub(crate) key: [u8; 16],
}

impl SessionEvidence {
    pub(crate) fn fingerprint(&self) -> String {
        format_fingerprint(&self.key)
    }
}

#[derive(Debug)]
pub(crate) struct SessionTaintEvidence {
    pub(crate) key: [u8; 16],
}

impl SessionTaintEvidence {
    pub(crate) fn fingerprint(&self) -> String {
        format_fingerprint(&self.key)
    }
}

#[derive(Debug)]
pub(crate) struct TaintedSessionBlock {
    pub(crate) key: [u8; 16],
    pub(crate) blocks: u32,
    pub(crate) cross_ip: bool,
}

impl TaintedSessionBlock {
    pub(crate) fn fingerprint(&self) -> String {
        format_fingerprint(&self.key)
    }
}

fn format_fingerprint(key: &[u8; 16]) -> String {
    key[..4].iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Entry {
    identity: [u8; 16],
    baseline: Option<CountryCode>,
    observations: u32,
    confirmed: bool,
    ambiguous: bool,
    seen: Vec<CountryCode>,
    seen_overflow: bool,
    tainted_until: Option<Instant>,
    tainted_by: Option<IpAddr>,
    taint_scored: Vec<IpAddr>,
    tainted_blocks: u16,
    updated: Instant,
}

#[derive(Default)]
struct Shard {
    entries: HashMap<[u8; 16], Entry>,
}

pub(crate) struct SessionTracker {
    shards: Vec<Mutex<Shard>>,
    tracked: AtomicUsize,
}

impl SessionTracker {
    pub(crate) fn new() -> Self {
        Self {
            shards: (0..SHARD_COUNT)
                .map(|_| Mutex::new(Shard::default()))
                .collect(),
            tracked: AtomicUsize::new(0),
        }
    }

    pub(crate) fn observe_request(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        country: CountryCode,
        config: &SessionConfig,
    ) -> Option<SessionEvidence> {
        self.observe_request_at(host, cookies, country, config, Instant::now())
    }

    pub(crate) fn observe_response(
        &self,
        host: &str,
        headers: &HeaderMap,
        country: CountryCode,
        config: &SessionConfig,
    ) {
        self.observe_response_at(host, headers, country, config, Instant::now());
    }

    /// Mark the request's configured session cookie as tainted by `source_key`
    /// so a different IP presenting the same session cookie can inherit a
    /// low-weight cross-IP continuity signal. Works even without GeoIP.
    pub(crate) fn taint_session(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
    ) {
        self.taint_session_at(host, cookies, source_key, config, Instant::now());
    }

    /// Observe whether `source_key` is presenting a session cookie tainted by
    /// a different IP. Returns at most one evidence record per `(session, ip)`
    /// per taint episode.
    pub(crate) fn observe_taint(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
    ) -> Option<SessionTaintEvidence> {
        self.observe_taint_at(host, cookies, source_key, config, Instant::now())
    }

    /// Record a WAF rule block on a request carrying an already-tainted
    /// session cookie. Returns `None` when the session is clean or expired.
    /// Extends the active taint TTL and increments the cross-IP block counter
    /// on the session entry so multi-IP rotation cannot reset block counts.
    pub(crate) fn record_tainted_block(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
    ) -> Option<TaintedSessionBlock> {
        self.record_tainted_block_at(host, cookies, source_key, config, Instant::now())
    }

    fn taint_session_at(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
        now: Instant,
    ) {
        if !config.enabled || config.taint_ttl.is_zero() {
            return;
        }
        let Some((name, value)) = selected_cookie(cookies, &config.cookies) else {
            return;
        };
        if value.len() > MAX_COOKIE_VALUE_BYTES {
            return;
        }
        let key = session_key(host, name, value);
        let expires = now + config.taint_ttl;
        let mut shard = lock(&self.shards[shard_index(&key)]);
        self.prune(&mut shard, &key, config, now);
        if let Some(entry) = shard.entries.get_mut(&key) {
            entry.updated = now;
            if entry.tainted_until.is_none_or(|until| until <= now) {
                entry.taint_scored.clear();
                entry.tainted_blocks = 0;
            }
            entry.tainted_until = Some(expires);
            entry.tainted_by = Some(source_key);
            return;
        }
        let entry = Entry {
            identity: session_identity(host, name),
            baseline: None,
            observations: 0,
            confirmed: false,
            ambiguous: false,
            seen: Vec::new(),
            seen_overflow: false,
            tainted_until: Some(expires),
            tainted_by: Some(source_key),
            taint_scored: Vec::new(),
            tainted_blocks: 0,
            updated: now,
        };
        self.insert(&mut shard, key, entry, config.max_tracked);
    }

    fn observe_taint_at(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
        now: Instant,
    ) -> Option<SessionTaintEvidence> {
        if !config.enabled || config.taint_ttl.is_zero() {
            return None;
        }
        let (name, value) = selected_cookie(cookies, &config.cookies)?;
        if value.len() > MAX_COOKIE_VALUE_BYTES {
            return None;
        }
        let key = session_key(host, name, value);
        let mut shard = lock(&self.shards[shard_index(&key)]);
        self.prune(&mut shard, &key, config, now);
        let entry = shard.entries.get_mut(&key)?;
        entry.updated = now;
        let until = entry.tainted_until?;
        if until <= now {
            entry.tainted_until = None;
            entry.tainted_by = None;
            entry.taint_scored.clear();
            entry.tainted_blocks = 0;
            return None;
        }
        if entry.tainted_by == Some(source_key)
            || entry.taint_scored.contains(&source_key)
            || entry.taint_scored.len() >= MAX_TAINT_SCORED_IPS
        {
            return None;
        }
        entry.taint_scored.push(source_key);
        Some(SessionTaintEvidence { key })
    }

    fn record_tainted_block_at(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        source_key: IpAddr,
        config: &SessionConfig,
        now: Instant,
    ) -> Option<TaintedSessionBlock> {
        if !config.enabled || config.taint_ttl.is_zero() {
            return None;
        }
        let (name, value) = selected_cookie(cookies, &config.cookies)?;
        if value.len() > MAX_COOKIE_VALUE_BYTES {
            return None;
        }
        let key = session_key(host, name, value);
        let mut shard = lock(&self.shards[shard_index(&key)]);
        self.prune(&mut shard, &key, config, now);
        let entry = shard.entries.get_mut(&key)?;
        let until = entry.tainted_until?;
        if until <= now {
            entry.tainted_until = None;
            entry.tainted_by = None;
            entry.taint_scored.clear();
            entry.tainted_blocks = 0;
            return None;
        }
        entry.updated = now;
        entry.tainted_until = Some(now + config.taint_ttl);
        entry.tainted_blocks = entry.tainted_blocks.saturating_add(1);
        Some(TaintedSessionBlock {
            key,
            blocks: u32::from(entry.tainted_blocks),
            cross_ip: entry.tainted_by != Some(source_key),
        })
    }

    fn observe_request_at(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        country: CountryCode,
        config: &SessionConfig,
        now: Instant,
    ) -> Option<SessionEvidence> {
        if !config.enabled {
            return None;
        }
        let (name, value) = selected_cookie(cookies, &config.cookies)?;
        if value.len() > MAX_COOKIE_VALUE_BYTES {
            return None;
        }
        let key = session_key(host, name, value);
        let mut shard = lock(&self.shards[shard_index(&key)]);
        self.prune(&mut shard, &key, config, now);
        if let Some(entry) = shard.entries.get_mut(&key) {
            entry.updated = now;
            if entry.ambiguous {
                return None;
            }
            let Some(baseline) = entry.baseline else {
                entry.baseline = Some(country);
                entry.observations = 1;
                entry.confirmed = config.baseline_min_observations <= 1;
                return None;
            };
            if !entry.confirmed {
                if country == baseline {
                    entry.observations = entry.observations.saturating_add(1);
                    if entry.observations >= config.baseline_min_observations {
                        entry.confirmed = true;
                    }
                } else {
                    entry.ambiguous = true;
                }
                return None;
            }
            if country == baseline || entry.seen.contains(&country) {
                return None;
            }
            if entry.seen_overflow || entry.seen.len() >= MAX_SEEN_COUNTRIES {
                entry.seen_overflow = true;
                return None;
            }
            entry.seen.push(country);
            return Some(SessionEvidence {
                from: baseline,
                to: country,
                key,
            });
        }

        let entry = Entry {
            identity: session_identity(host, name),
            baseline: Some(country),
            observations: 1,
            confirmed: config.baseline_min_observations <= 1,
            ambiguous: false,
            seen: Vec::new(),
            seen_overflow: false,
            tainted_until: None,
            tainted_by: None,
            taint_scored: Vec::new(),
            tainted_blocks: 0,
            updated: now,
        };
        self.insert(&mut shard, key, entry, config.max_tracked);
        None
    }

    fn observe_response_at(
        &self,
        host: &str,
        headers: &HeaderMap,
        country: CountryCode,
        config: &SessionConfig,
        now: Instant,
    ) {
        if !config.enabled {
            return;
        }
        for header in headers.get_all(SET_COOKIE) {
            let Ok(header) = header.to_str() else {
                continue;
            };
            let Some((name, value, deletion)) = parse_set_cookie(header) else {
                continue;
            };
            if !config.cookies.iter().any(|cookie| cookie == name)
                || value.len() > MAX_COOKIE_VALUE_BYTES
            {
                continue;
            }
            let key = session_key(host, name, value);
            if deletion {
                self.remove_identity(&session_identity(host, name));
                continue;
            }
            let mut shard = lock(&self.shards[shard_index(&key)]);
            self.prune(&mut shard, &key, config, now);
            if let Some(entry) = shard.entries.get_mut(&key) {
                // A server often refreshes the same session cookie on every
                // response. Do not let a refresh from another country move an
                // established baseline; that would let a stolen cookie's new
                // source become the baseline and reverse the verdict.
                if entry.baseline.is_none() || entry.baseline == Some(country) {
                    entry.baseline = Some(country);
                    entry.observations = config.baseline_min_observations.max(1);
                    entry.confirmed = true;
                    entry.ambiguous = false;
                }
                entry.updated = now;
                continue;
            }
            let entry = Entry {
                identity: session_identity(host, name),
                baseline: Some(country),
                observations: config.baseline_min_observations.max(1),
                confirmed: true,
                ambiguous: false,
                seen: Vec::new(),
                seen_overflow: false,
                tainted_until: None,
                tainted_by: None,
                taint_scored: Vec::new(),
                tainted_blocks: 0,
                updated: now,
            };
            self.insert(&mut shard, key, entry, config.max_tracked);
        }
    }

    fn remove_identity(&self, identity: &[u8; 16]) {
        for mutex in &self.shards {
            let mut shard = lock(mutex);
            let keys = shard
                .entries
                .iter()
                .filter(|(_, entry)| &entry.identity == identity)
                .map(|(key, _)| *key)
                .collect::<Vec<_>>();
            for key in keys {
                if shard.entries.remove(&key).is_some() {
                    self.tracked.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn prune(&self, shard: &mut Shard, key: &[u8; 16], config: &SessionConfig, now: Instant) {
        let stale = shard.entries.get(key).is_some_and(|entry| {
            now.saturating_duration_since(entry.updated) >= config.baseline_ttl
        });
        if stale && shard.entries.remove(key).is_some() {
            self.tracked.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn insert(&self, shard: &mut Shard, key: [u8; 16], entry: Entry, max_tracked: usize) {
        if !shard.entries.contains_key(&key)
            && self.tracked.load(Ordering::Relaxed) >= max_tracked
            && !self.evict_one(shard)
        {
            return;
        }
        if shard.entries.insert(key, entry).is_none() {
            self.tracked.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn evict_one(&self, shard: &mut Shard) -> bool {
        let oldest = shard
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.updated)
            .map(|(key, _)| *key);
        if let Some(key) = oldest
            && shard.entries.remove(&key).is_some()
        {
            self.tracked.fetch_sub(1, Ordering::Relaxed);
            return true;
        }
        false
    }
}

fn selected_cookie<'a>(
    cookies: &'a [(Cow<'a, str>, Cow<'a, str>)],
    names: &[String],
) -> Option<(&'a str, &'a str)> {
    for name in names {
        let mut values = cookies
            .iter()
            .filter(|(cookie_name, _)| cookie_name.as_ref() == name);
        let Some(first) = values.next() else {
            continue;
        };
        if values.next().is_some() {
            continue;
        }
        let value = unquote(first.1.as_ref());
        if value.is_empty() {
            continue;
        }
        return Some((first.0.as_ref(), value));
    }
    None
}

fn parse_set_cookie(header: &str) -> Option<(&str, &str, bool)> {
    let mut parts = header.split(';');
    let pair = parts.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let value = unquote(value);
    let mut deletion = value.is_empty();
    for attribute in parts {
        if let Some((key, value)) = attribute.trim().split_once('=')
            && key.trim().eq_ignore_ascii_case("max-age")
            && value.trim() == "0"
        {
            deletion = true;
        }
    }
    Some((name, value, deletion))
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn session_identity(host: &str, name: &str) -> [u8; 16] {
    let mut context = Context::new(&SHA256);
    context.update(b"kunato-session-identity\0");
    context.update(host.trim_end_matches('.').to_ascii_lowercase().as_bytes());
    context.update(b"\0");
    context.update(name.as_bytes());
    let digest = context.finish();
    let mut identity = [0; 16];
    identity.copy_from_slice(&digest.as_ref()[..16]);
    identity
}

fn session_key(host: &str, name: &str, value: &str) -> [u8; 16] {
    let mut context = Context::new(&SHA256);
    context.update(b"kunato-session\0");
    context.update(host.trim_end_matches('.').to_ascii_lowercase().as_bytes());
    context.update(b"\0");
    context.update(name.as_bytes());
    context.update(b"\0");
    context.update(value.as_bytes());
    let digest = context.finish();
    let mut key = [0; 16];
    key.copy_from_slice(&digest.as_ref()[..16]);
    key
}

fn shard_index(key: &[u8; 16]) -> usize {
    usize::from(key[0]) % SHARD_COUNT
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::time::Duration;

    use http::HeaderValue;

    use super::*;

    fn config() -> SessionConfig {
        SessionConfig {
            enabled: true,
            cookies: vec!["session".to_owned()],
            baseline_min_observations: 2,
            baseline_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            max_tracked: 100,
            taint_ttl: Duration::from_secs(900),
            taint_fast_ban_blocks: 3,
        }
    }

    fn cookies(value: &str) -> Vec<(Cow<'_, str>, Cow<'_, str>)> {
        vec![(Cow::Borrowed("session"), Cow::Borrowed(value))]
    }

    fn japan() -> CountryCode {
        CountryCode::parse("JP").expect("JP")
    }

    fn united_states() -> CountryCode {
        CountryCode::parse("US").expect("US")
    }

    #[test]
    fn request_side_baseline_requires_observations_before_scoring() {
        let tracker = SessionTracker::new();
        let config = config();
        let now = Instant::now();
        assert!(
            tracker
                .observe_request_at("example.test", &cookies("abc"), japan(), &config, now)
                .is_none()
        );
        assert!(
            tracker
                .observe_request_at(
                    "example.test",
                    &cookies("abc"),
                    united_states(),
                    &config,
                    now + Duration::from_secs(1)
                )
                .is_none(),
            "a different country before confirmation makes the session ambiguous"
        );
        assert!(
            tracker
                .observe_request_at(
                    "example.test",
                    &cookies("abc"),
                    japan(),
                    &config,
                    now + Duration::from_secs(2)
                )
                .is_none()
        );
    }

    #[test]
    fn confirmed_baseline_scores_only_the_new_country_source() {
        let tracker = SessionTracker::new();
        let config = config();
        let now = Instant::now();
        tracker.observe_request_at("example.test", &cookies("abc"), japan(), &config, now);
        tracker.observe_request_at(
            "example.test",
            &cookies("abc"),
            japan(),
            &config,
            now + Duration::from_secs(1),
        );
        let evidence = tracker
            .observe_request_at(
                "example.test",
                &cookies("abc"),
                united_states(),
                &config,
                now + Duration::from_secs(2),
            )
            .expect("country mismatch");
        assert_eq!(evidence.from, japan());
        assert_eq!(evidence.to, united_states());
        assert_eq!(evidence.fingerprint().len(), 8);
        assert!(
            tracker
                .observe_request_at(
                    "example.test",
                    &cookies("abc"),
                    united_states(),
                    &config,
                    now + Duration::from_secs(3)
                )
                .is_none(),
            "a seen country is not scored repeatedly"
        );
    }

    #[test]
    fn set_cookie_confirms_the_baseline_before_the_next_request() {
        let tracker = SessionTracker::new();
        let config = config();
        let now = Instant::now();
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("session=abc; Path=/; HttpOnly"),
        );
        tracker.observe_response_at("example.test", &headers, japan(), &config, now);
        let evidence = tracker
            .observe_request_at(
                "example.test",
                &cookies("abc"),
                united_states(),
                &config,
                now + Duration::from_secs(1),
            )
            .expect("set-cookie baseline");
        assert_eq!(evidence.from, japan());
        assert_eq!(evidence.to, united_states());
    }

    #[test]
    fn set_cookie_refresh_does_not_move_an_established_baseline() {
        let tracker = SessionTracker::new();
        let config = config();
        let now = Instant::now();
        let mut japan_headers = HeaderMap::new();
        japan_headers.append(SET_COOKIE, HeaderValue::from_static("session=abc; Path=/"));
        tracker.observe_response_at("example.test", &japan_headers, japan(), &config, now);
        let mut attacker_headers = HeaderMap::new();
        attacker_headers.append(SET_COOKIE, HeaderValue::from_static("session=abc; Path=/"));
        tracker.observe_response_at(
            "example.test",
            &attacker_headers,
            united_states(),
            &config,
            now + Duration::from_secs(1),
        );
        let evidence = tracker
            .observe_request_at(
                "example.test",
                &cookies("abc"),
                united_states(),
                &config,
                now + Duration::from_secs(2),
            )
            .expect("the refreshed cookie must not replace the JP baseline");
        assert_eq!(evidence.from, japan());
        assert_eq!(evidence.to, united_states());
    }

    #[test]
    fn deletion_removes_the_session() {
        let tracker = SessionTracker::new();
        let config = config();
        let now = Instant::now();
        let mut headers = HeaderMap::new();
        headers.append(SET_COOKIE, HeaderValue::from_static("session=abc; Path=/"));
        tracker.observe_response_at("example.test", &headers, japan(), &config, now);
        let mut deletion = HeaderMap::new();
        deletion.append(
            SET_COOKIE,
            HeaderValue::from_static("session=; Max-Age=0; Path=/"),
        );
        tracker.observe_response_at(
            "example.test",
            &deletion,
            japan(),
            &config,
            now + Duration::from_secs(1),
        );
        assert!(
            tracker
                .observe_request_at(
                    "example.test",
                    &cookies("abc"),
                    united_states(),
                    &config,
                    now + Duration::from_secs(2)
                )
                .is_none()
        );
    }

    #[test]
    fn expiry_resets_an_unconfirmed_baseline() {
        let tracker = SessionTracker::new();
        let mut config = config();
        config.baseline_ttl = Duration::from_secs(10);
        let now = Instant::now();
        tracker.observe_request_at("example.test", &cookies("abc"), japan(), &config, now);
        tracker.observe_request_at(
            "example.test",
            &cookies("abc"),
            united_states(),
            &config,
            now + Duration::from_secs(11),
        );
        assert!(
            tracker
                .observe_request_at(
                    "example.test",
                    &cookies("abc"),
                    united_states(),
                    &config,
                    now + Duration::from_secs(12)
                )
                .is_none()
        );
    }

    #[test]
    fn max_tracked_is_bounded() {
        let tracker = SessionTracker::new();
        let mut config = config();
        config.max_tracked = 1;
        let now = Instant::now();
        tracker.observe_request_at("example.test", &cookies("a"), japan(), &config, now);
        tracker.observe_request_at(
            "example.test",
            &cookies("b"),
            japan(),
            &config,
            now + Duration::from_secs(1),
        );
        assert!(tracker.tracked.load(Ordering::Relaxed) <= 1);
    }

    #[test]
    fn cross_ip_session_taint_propagates_without_geoip_and_respects_ttl() {
        let tracker = SessionTracker::new();
        let mut cfg = config();
        cfg.taint_ttl = Duration::from_secs(60);
        let now = Instant::now();
        let ip_a: IpAddr = "203.0.113.10".parse().expect("ip");
        let ip_b: IpAddr = "203.0.113.11".parse().expect("ip");
        let ip_c: IpAddr = "203.0.113.12".parse().expect("ip");

        // Tainting works even when no GeoIP baseline exists for the session.
        tracker.taint_session_at("example.test", &cookies("sess1"), ip_a, &cfg, now);

        // Same IP is never self-scored.
        assert!(
            tracker
                .observe_taint_at("example.test", &cookies("sess1"), ip_a, &cfg, now)
                .is_none()
        );

        // Different IP gets one taint observation per episode.
        let evidence = tracker
            .observe_taint_at(
                "example.test",
                &cookies("sess1"),
                ip_b,
                &cfg,
                now + Duration::from_secs(5),
            )
            .expect("cross-IP taint");
        assert_eq!(evidence.fingerprint().len(), 8);
        assert!(
            tracker
                .observe_taint_at(
                    "example.test",
                    &cookies("sess1"),
                    ip_b,
                    &cfg,
                    now + Duration::from_secs(10),
                )
                .is_none(),
            "same second IP is scored at most once per taint episode"
        );

        // After taint_ttl expires, another IP does not inherit stale taint.
        assert!(
            tracker
                .observe_taint_at(
                    "example.test",
                    &cookies("sess1"),
                    ip_c,
                    &cfg,
                    now + Duration::from_secs(61),
                )
                .is_none()
        );

        // Zero taint_ttl disables cross-IP session tainting cleanly.
        cfg.taint_ttl = Duration::ZERO;
        tracker.taint_session_at("example.test", &cookies("sess2"), ip_a, &cfg, now);
        assert!(
            tracker
                .observe_taint_at("example.test", &cookies("sess2"), ip_b, &cfg, now)
                .is_none()
        );
    }

    #[test]
    fn tainted_session_tracks_cross_ip_blocks_and_scales_to_16_plus_ips() {
        let tracker = SessionTracker::new();
        let mut cfg = config();
        cfg.taint_ttl = Duration::from_secs(60);
        let now = Instant::now();
        let origin_ip: IpAddr = "203.0.113.10".parse().unwrap();

        // Untainted session does not record tainted blocks.
        assert!(
            tracker
                .record_tainted_block_at("example.test", &cookies("s1"), origin_ip, &cfg, now)
                .is_none()
        );

        tracker.taint_session_at("example.test", &cookies("s1"), origin_ip, &cfg, now);

        // At least 16 distinct rotated IPs must each receive SessionTaint and accumulate blocks.
        for idx in 11u8..=26u8 {
            let rotated: IpAddr = format!("203.0.113.{idx}").parse().unwrap();
            let ev = tracker.observe_taint_at(
                "example.test",
                &cookies("s1"),
                rotated,
                &cfg,
                now + Duration::from_secs(u64::from(idx)),
            );
            assert!(ev.is_some(), "rotated IP .{idx} must receive SessionTaint");
            let hit = tracker
                .record_tainted_block_at(
                    "example.test",
                    &cookies("s1"),
                    rotated,
                    &cfg,
                    now + Duration::from_secs(u64::from(idx)),
                )
                .expect("tainted block recorded");
            assert!(hit.cross_ip);
            assert_eq!(hit.blocks, u32::from(idx - 10));
        }

        // Advancing past taint_ttl from the last active block resets tainted_blocks cleanly.
        let late: IpAddr = "203.0.113.30".parse().unwrap();
        assert!(
            tracker
                .record_tainted_block_at(
                    "example.test",
                    &cookies("s1"),
                    late,
                    &cfg,
                    now + Duration::from_secs(26 + 61),
                )
                .is_none()
        );
    }
}
