//! Bounded cumulative email drip protection across source IPs, authenticated
//! sessions (Bearer tokens / session cookies), and normalized routes.
//!
//! Single-response email DLP catches bulk dumps (`>= min_unique` in one
//! response), whereas this tracker closes low-and-slow exfiltration where an
//! attacker fetches 1–4 distinct emails per request (IDOR loops such as
//! `/api/Users/1`, `/api/Users/2`, ..., paginated `?limit=4` walks, cross-IP
//! JWT dripping, or distributed unauthenticated scraping across many IPs).
//!
//! Raw email addresses are never stored: only 64-bit hashes of lowercased
//! addresses are counted inside fixed-capacity tables, and exact hash vectors
//! are freed as soon as a budget trips.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::config::EmailDrip;
use crate::decoding::normalize_path;
use crate::response_dlp::EmailFindingKind;

const MAX_DRIP_SOURCES: usize = 4096;
const MAX_DRIP_SESSIONS: usize = 4096;
const MAX_DRIP_ROUTES: usize = 256;
const MAX_EXACT_HASHES: usize = 64;
const MAX_ROUTE_SEGMENTS: usize = 16;
const SKETCH_WORDS: usize = 32;
const SKETCH_BITS: usize = SKETCH_WORDS * 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EmailDripTrigger {
    SourceIp { count: usize },
    Session { count: usize },
    Route { count: usize, sources: usize },
}

impl EmailDripTrigger {
    pub(crate) const fn finding_kind(self) -> EmailFindingKind {
        match self {
            Self::SourceIp { .. } => EmailFindingKind::SourceDrip,
            Self::Session { .. } => EmailFindingKind::SessionDrip,
            Self::Route { .. } => EmailFindingKind::RouteDrip,
        }
    }

    pub(crate) const fn count(self) -> usize {
        match self {
            Self::SourceIp { count } | Self::Session { count } | Self::Route { count, .. } => count,
        }
    }
}

enum DistinctSet {
    Exact(Vec<u64>),
    Sketch(Box<[u64; SKETCH_WORDS]>),
}

impl DistinctSet {
    fn new(threshold: usize) -> Self {
        if threshold <= MAX_EXACT_HASHES {
            Self::Exact(Vec::new())
        } else {
            Self::Sketch(Box::new([0u64; SKETCH_WORDS]))
        }
    }

    fn insert(&mut self, hash: u64) {
        match self {
            Self::Exact(items) => {
                if !items.contains(&hash) && items.len() < MAX_EXACT_HASHES {
                    items.push(hash);
                }
            }
            Self::Sketch(words) => {
                let bit = (mix64(hash) as usize) & (SKETCH_BITS - 1);
                words[bit / 64] |= 1u64 << (bit % 64);
            }
        }
    }

    fn count(&self) -> usize {
        match self {
            Self::Exact(items) => items.len(),
            Self::Sketch(words) => {
                let ones: u32 = words.iter().map(|word| word.count_ones()).sum();
                if ones == 0 {
                    return 0;
                }
                let m = SKETCH_BITS as f64;
                let zeros = (SKETCH_BITS as u32).saturating_sub(ones);
                if zeros == 0 {
                    return (m * m.ln()).round() as usize;
                }
                (-m * (f64::from(zeros) / m).ln()).round() as usize
            }
        }
    }

    fn release(&mut self) {
        match self {
            Self::Exact(items) => {
                items.clear();
                items.shrink_to_fit();
            }
            Self::Sketch(words) => {
                words.fill(0);
            }
        }
    }
}

struct SourceDripEntry {
    window_start: Instant,
    emails: DistinctSet,
    tripped_count: usize,
    exhausted_until: Option<Instant>,
    last_seen: Instant,
}

impl SourceDripEntry {
    fn new(now: Instant, threshold: usize) -> Self {
        Self {
            window_start: now,
            emails: DistinctSet::new(threshold),
            tripped_count: 0,
            exhausted_until: None,
            last_seen: now,
        }
    }

    fn is_live(&self, now: Instant, window: Duration) -> bool {
        self.exhausted_until.is_some_and(|until| until > now)
            || now.saturating_duration_since(self.window_start) < window
    }

    fn observe(
        &mut self,
        hashes: &[u64],
        window: Duration,
        threshold: usize,
        now: Instant,
    ) -> Option<usize> {
        self.last_seen = now;
        if self.exhausted_until.is_some_and(|until| until > now) {
            return Some(self.tripped_count.max(threshold));
        }
        let expired = self.exhausted_until.is_some()
            || now.saturating_duration_since(self.window_start) >= window;
        if expired {
            self.window_start = now;
            self.emails = DistinctSet::new(threshold);
            self.tripped_count = 0;
            self.exhausted_until = None;
        }
        for &hash in hashes {
            self.emails.insert(hash);
            let count = self.emails.count();
            if count >= threshold {
                self.tripped_count = count;
                self.exhausted_until = Some(now + window);
                self.emails.release();
                return Some(count);
            }
        }
        None
    }
}

struct RouteDripEntry {
    window_start: Instant,
    emails: DistinctSet,
    sources: DistinctSet,
    tripped_emails: usize,
    tripped_sources: usize,
    active_until: Option<Instant>,
    last_seen: Instant,
}

impl RouteDripEntry {
    fn new(now: Instant, email_threshold: usize, source_threshold: usize) -> Self {
        Self {
            window_start: now,
            emails: DistinctSet::new(email_threshold),
            sources: DistinctSet::new(source_threshold),
            tripped_emails: 0,
            tripped_sources: 0,
            active_until: None,
            last_seen: now,
        }
    }

    fn is_live(&self, now: Instant, window: Duration) -> bool {
        self.active_until.is_some_and(|until| until > now)
            || now.saturating_duration_since(self.window_start) < window
    }

    fn observe(
        &mut self,
        source_hash: u64,
        hashes: &[u64],
        drip: &EmailDrip,
        now: Instant,
    ) -> Option<(usize, usize)> {
        self.last_seen = now;
        if self.active_until.is_some_and(|until| until > now) {
            return Some((
                self.tripped_emails.max(drip.route_min_unique),
                self.tripped_sources.max(drip.route_min_sources),
            ));
        }
        let expired = self.active_until.is_some()
            || now.saturating_duration_since(self.window_start) >= drip.window;
        if expired {
            self.window_start = now;
            self.emails = DistinctSet::new(drip.route_min_unique);
            self.sources = DistinctSet::new(drip.route_min_sources);
            self.tripped_emails = 0;
            self.tripped_sources = 0;
            self.active_until = None;
        }
        self.sources.insert(source_hash);
        for &hash in hashes {
            self.emails.insert(hash);
        }
        let email_count = self.emails.count();
        let source_count = self.sources.count();
        if email_count >= drip.route_min_unique && source_count >= drip.route_min_sources {
            self.tripped_emails = email_count;
            self.tripped_sources = source_count;
            self.active_until = Some(now + drip.route_duration);
            self.emails.release();
            self.sources.release();
            return Some((email_count, source_count));
        }
        None
    }
}

#[derive(Default)]
pub(crate) struct EmailDripTracker {
    sources: Mutex<HashMap<IpAddr, SourceDripEntry>>,
    sessions: Mutex<HashMap<[u8; 16], SourceDripEntry>>,
    routes: Mutex<HashMap<u64, RouteDripEntry>>,
}

impl EmailDripTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe(
        &self,
        ip_key: IpAddr,
        session_keys: &[[u8; 16]],
        host: &str,
        path: &str,
        email_hashes: &[u64],
        drip: &EmailDrip,
    ) -> Option<EmailDripTrigger> {
        self.observe_at(
            ip_key,
            session_keys,
            host,
            path,
            email_hashes,
            drip,
            Instant::now(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_at(
        &self,
        ip_key: IpAddr,
        session_keys: &[[u8; 16]],
        host: &str,
        path: &str,
        email_hashes: &[u64],
        drip: &EmailDrip,
        now: Instant,
    ) -> Option<EmailDripTrigger> {
        if !drip.is_active() || email_hashes.is_empty() {
            return None;
        }

        // Acquire and release each bounded table independently (never nested).
        let source_hit = if drip.source_min_unique > 0 {
            let mut table = lock(&self.sources);
            if !table.contains_key(&ip_key) && table.len() >= MAX_DRIP_SOURCES {
                prune_sources(&mut table, now, drip.window, MAX_DRIP_SOURCES);
            }
            let entry = table
                .entry(ip_key)
                .or_insert_with(|| SourceDripEntry::new(now, drip.source_min_unique));
            entry
                .observe(email_hashes, drip.window, drip.source_min_unique, now)
                .map(|count| EmailDripTrigger::SourceIp { count })
        } else {
            None
        };

        let session_hit = if drip.source_min_unique > 0 && !session_keys.is_empty() {
            let mut table = lock(&self.sessions);
            let mut triggered = None;
            for &session_key in session_keys {
                if !table.contains_key(&session_key) && table.len() >= MAX_DRIP_SESSIONS {
                    prune_sources(&mut table, now, drip.window, MAX_DRIP_SESSIONS);
                }
                let entry = table
                    .entry(session_key)
                    .or_insert_with(|| SourceDripEntry::new(now, drip.source_min_unique));
                if let Some(count) =
                    entry.observe(email_hashes, drip.window, drip.source_min_unique, now)
                    && triggered.is_none()
                {
                    triggered = Some(EmailDripTrigger::Session { count });
                }
            }
            triggered
        } else {
            None
        };

        let route_hit = if drip.route_min_unique > 0 {
            let route_key = route_table_key(host, path);
            let source_hash = ip_hash(ip_key);
            let mut table = lock(&self.routes);
            if !table.contains_key(&route_key) && table.len() >= MAX_DRIP_ROUTES {
                table.retain(|_, entry| entry.is_live(now, drip.window));
                if table.len() >= MAX_DRIP_ROUTES
                    && let Some(oldest) = table
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_seen)
                        .map(|(&key, _)| key)
                {
                    table.remove(&oldest);
                }
            }
            let entry = table.entry(route_key).or_insert_with(|| {
                RouteDripEntry::new(now, drip.route_min_unique, drip.route_min_sources)
            });
            entry
                .observe(source_hash, email_hashes, drip, now)
                .map(|(count, sources)| EmailDripTrigger::Route { count, sources })
        } else {
            None
        };

        source_hit.or(session_hit).or(route_hit)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn prune_sources<K: Copy + Eq + std::hash::Hash>(
    table: &mut HashMap<K, SourceDripEntry>,
    now: Instant,
    window: Duration,
    max_entries: usize,
) {
    table.retain(|_, entry| entry.is_live(now, window));
    if table.len() >= max_entries
        && let Some(oldest) = table
            .iter()
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(&key, _)| key)
    {
        table.remove(&oldest);
    }
}

/// Normalize a request path into a low-cardinality route pattern so IDOR walks
/// such as `/api/Users/1`, `/api/Users/2`, and `/api/Users/<uuid>` collapse to
/// `/api/users/:id` while static routes like `/rest/user/whoami` stay distinct.
pub(crate) fn canonical_drip_route(path: &str) -> String {
    let normalized = normalize_path(path);
    let canonical = normalized.as_deref().unwrap_or(path);
    let mut out = String::new();
    let mut segments = 0usize;
    for raw in canonical.split('/') {
        if raw.is_empty() {
            continue;
        }
        if segments >= MAX_ROUTE_SEGMENTS {
            break;
        }
        out.push('/');
        if is_dynamic_id_segment(raw) {
            out.push_str(":id");
        } else {
            out.push_str(&raw.to_ascii_lowercase());
        }
        segments += 1;
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn is_dynamic_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Pure numeric IDs (`/api/Users/42`).
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUIDs (`550e8400-e29b-41d4-a716-446655440000`).
    if seg.len() == 36
        && seg.as_bytes()[8] == b'-'
        && seg.as_bytes()[13] == b'-'
        && seg.as_bytes()[18] == b'-'
        && seg.as_bytes()[23] == b'-'
        && seg
            .bytes()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
    {
        return true;
    }
    // Pure hex digests / ObjectIds (`len >= 8` with at least one digit so
    // alphabetic English words remain literal).
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit())
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Long opaque tokens / ULIDs / prefixed IDs (`len >= 16` with >= 4 digits).
    if seg.len() >= 16
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && seg.bytes().filter(u8::is_ascii_digit).count() >= 4
    {
        return true;
    }
    false
}

fn route_table_key(host: &str, path: &str) -> u64 {
    let route = canonical_drip_route(path);
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in host.trim_end_matches('.').bytes() {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= 0xff;
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for byte in route.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    mix64(hash)
}

fn ip_hash(ip: IpAddr) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
    }
    mix64(hash)
}

fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_drip() -> EmailDrip {
        EmailDrip {
            enabled: true,
            window: Duration::from_secs(15 * 60),
            source_min_unique: 10,
            route_min_unique: 30,
            route_min_sources: 3,
            route_duration: Duration::from_secs(15 * 60),
        }
    }

    #[test]
    fn canonical_drip_route_collapses_ids_and_preserves_static_segments() {
        assert_eq!(canonical_drip_route("/api/Users/1"), "/api/users/:id");
        assert_eq!(canonical_drip_route("/api/Users/3525"), "/api/users/:id");
        assert_eq!(
            canonical_drip_route("/api/Users/550e8400-e29b-41d4-a716-446655440000"),
            "/api/users/:id"
        );
        assert_eq!(
            canonical_drip_route("/api/Users/507f1f77bcf86cd799439011"),
            "/api/users/:id"
        );
        assert_eq!(
            canonical_drip_route("/v1/customers/cus_01J9X4K8M2P7Q3R5S6T8/profile"),
            "/v1/customers/:id/profile"
        );
        assert_eq!(
            canonical_drip_route("/rest/user/whoami"),
            "/rest/user/whoami"
        );
        assert_eq!(
            canonical_drip_route("/rest/user/authentication-details"),
            "/rest/user/authentication-details"
        );
    }

    #[test]
    fn repeated_own_email_never_trips_while_10th_unique_email_trips_source_and_resets_after_window()
    {
        let tracker = EmailDripTracker::new();
        let cfg = default_drip();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let t0 = Instant::now();

        // Visiting `/rest/user/whoami` 200 times with the same single email stays at count 1.
        for i in 0..200u64 {
            assert_eq!(
                tracker.observe_at(
                    ip,
                    &[],
                    "shop.test",
                    "/rest/user/whoami",
                    &[42],
                    &cfg,
                    t0 + Duration::from_secs(i),
                ),
                None
            );
        }

        // Dripping 8 more distinct emails (total 9 < 10) still stays allowed.
        for id in 2..=9u64 {
            assert_eq!(
                tracker.observe_at(
                    ip,
                    &[],
                    "shop.test",
                    &format!("/api/Users/{id}"),
                    &[100 + id],
                    &cfg,
                    t0 + Duration::from_secs(200 + id),
                ),
                None
            );
        }

        // 10th unique email trips `SourceIp` and stays tripped on subsequent single-email hits.
        assert_eq!(
            tracker.observe_at(
                ip,
                &[],
                "shop.test",
                "/api/Users/10",
                &[110],
                &cfg,
                t0 + Duration::from_secs(210),
            ),
            Some(EmailDripTrigger::SourceIp { count: 10 })
        );
        assert_eq!(
            tracker.observe_at(
                ip,
                &[],
                "shop.test",
                "/api/Users/11",
                &[111],
                &cfg,
                t0 + Duration::from_secs(220),
            ),
            Some(EmailDripTrigger::SourceIp { count: 10 })
        );

        // After `window` expires from trip time, budget resets cleanly.
        assert_eq!(
            tracker.observe_at(
                ip,
                &[],
                "shop.test",
                "/rest/user/whoami",
                &[42],
                &cfg,
                t0 + Duration::from_secs(210) + cfg.window + Duration::from_secs(1),
            ),
            None
        );
    }

    #[test]
    fn cross_ip_session_drip_catches_rotated_jwt_on_10th_unique_email() {
        let tracker = EmailDripTracker::new();
        let cfg = default_drip();
        let session_key = [0xab; 16];
        let t0 = Instant::now();

        for i in 1..=9u8 {
            let ip: IpAddr = format!("203.0.113.{i}").parse().unwrap();
            assert_eq!(
                tracker.observe_at(
                    ip,
                    &[session_key],
                    "shop.test",
                    &format!("/api/Users/{i}"),
                    &[u64::from(i) * 1000],
                    &cfg,
                    t0 + Duration::from_secs(u64::from(i) * 10),
                ),
                None
            );
        }

        // 10th distinct IP carrying the same session trips `Session`.
        let ip10: IpAddr = "203.0.113.10".parse().unwrap();
        assert_eq!(
            tracker.observe_at(
                ip10,
                &[session_key],
                "shop.test",
                "/api/Users/10",
                &[10_000],
                &cfg,
                t0 + Duration::from_secs(100),
            ),
            Some(EmailDripTrigger::Session { count: 10 })
        );
    }

    #[test]
    fn distributed_route_circuit_breaker_trips_across_ips_and_isolates_other_routes() {
        let tracker = EmailDripTracker::new();
        let mut cfg = default_drip();
        cfg.source_min_unique = 0; // isolate route circuit breaker
        cfg.route_min_unique = 12;
        cfg.route_min_sources = 3;
        let t0 = Instant::now();

        // 3 distinct IPs each fetch 4 unique emails on `/api/Users/:id` (total 12 emails).
        let mut hit = None;
        for src in 1..=3u8 {
            let ip: IpAddr = format!("198.51.100.{src}").parse().unwrap();
            for j in 0..4u64 {
                let email_id = u64::from(src) * 100 + j;
                hit = tracker.observe_at(
                    ip,
                    &[],
                    "shop.test",
                    &format!("/api/Users/{email_id}"),
                    &[email_id],
                    &cfg,
                    t0 + Duration::from_secs(j),
                );
            }
        }
        assert_eq!(
            hit,
            Some(EmailDripTrigger::Route {
                count: 12,
                sources: 3
            })
        );

        // Brand-new 4th IP hitting `/api/Users/999` is immediately caught by the tripped route.
        let ip4: IpAddr = "198.51.100.4".parse().unwrap();
        assert_eq!(
            tracker.observe_at(
                ip4,
                &[],
                "shop.test",
                "/api/Users/999",
                &[999],
                &cfg,
                t0 + Duration::from_secs(30),
            ),
            Some(EmailDripTrigger::Route {
                count: 12,
                sources: 3
            })
        );

        // Unrelated route `/rest/user/whoami` remains completely unaffected.
        assert_eq!(
            tracker.observe_at(
                ip4,
                &[],
                "shop.test",
                "/rest/user/whoami",
                &[999],
                &cfg,
                t0 + Duration::from_secs(31),
            ),
            None
        );

        // High-threshold linear-counting sketch (`> 64`) also triggers cleanly.
        let mut sketch_cfg = default_drip();
        sketch_cfg.source_min_unique = 0;
        sketch_cfg.route_min_unique = 120;
        sketch_cfg.route_min_sources = 3;
        let mut sketch_hit = None;
        for i in 1..=150u64 {
            let ip: IpAddr = format!("203.0.113.{}", (i % 5) + 1).parse().unwrap();
            if let Some(trigger) = tracker.observe_at(
                ip,
                &[],
                "sketch.test",
                &format!("/api/customers/{i}"),
                &[mix64(i + 777)],
                &sketch_cfg,
                t0 + Duration::from_secs(1),
            ) {
                sketch_hit = Some(trigger);
                break;
            }
        }
        assert!(matches!(sketch_hit, Some(EmailDripTrigger::Route { .. })));
    }
}
