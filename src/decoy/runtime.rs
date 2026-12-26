use std::fmt;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

use http::header::{HeaderMap, SERVER};

use super::config::{Issuance, Verification};
use super::token::{self, Invalid, Key};

/// Passive server/runtime banner metadata observed from real upstream responses
/// prior to `response_headers.remove`. Used under `camouflage.mode: origin` so
/// diagnostic lures (`phpinfo()`, `server-status`) agree with the real stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OriginFingerprint {
    pub php_version: Option<String>,
    pub apache_version: Option<String>,
    pub server_os: Option<String>,
}

const FP_PHP: u8 = 1 << 0;
const FP_APACHE: u8 = 1 << 1;
const FP_ALL: u8 = FP_PHP | FP_APACHE;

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
    origin_flags: AtomicU8,
    origin_fingerprint: Mutex<OriginFingerprint>,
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
            origin_flags: AtomicU8::new(0),
            origin_fingerprint: Mutex::new(OriginFingerprint::default()),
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

    /// Passively record `Server` and `X-Powered-By` banners from real upstream
    /// responses before `response_headers.remove` strips them. Uses an atomic
    /// bitmask fast path so steady-state proxying takes zero locks once observed.
    pub(crate) fn observe_origin_headers(&self, headers: &HeaderMap) {
        let flags = self.origin_flags.load(Ordering::Relaxed);
        if flags == FP_ALL {
            return;
        }
        let mut new_php = None;
        if flags & FP_PHP == 0
            && let Some(raw) = headers.get("x-powered-by").and_then(|v| v.to_str().ok())
        {
            new_php = parse_php_version(raw);
        }
        let mut new_apache = None;
        let mut new_os = None;
        if flags & FP_APACHE == 0
            && let Some(raw) = headers.get(SERVER).and_then(|v| v.to_str().ok())
        {
            let (ver, os) = parse_apache_banner(raw);
            new_apache = ver;
            new_os = os;
        }
        if new_php.is_none() && new_apache.is_none() && new_os.is_none() {
            return;
        }
        let mut fp = self
            .origin_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut updated_flags = flags;
        if let Some(php) = new_php
            && fp.php_version.is_none()
        {
            fp.php_version = Some(php);
            updated_flags |= FP_PHP;
        }
        if let Some(apache) = new_apache
            && fp.apache_version.is_none()
        {
            fp.apache_version = Some(apache);
            updated_flags |= FP_APACHE;
        }
        if let Some(os) = new_os
            && fp.server_os.is_none()
        {
            fp.server_os = Some(os);
        }
        self.origin_flags.store(updated_flags, Ordering::Relaxed);
    }

    pub(crate) fn origin_fingerprint(&self) -> Option<OriginFingerprint> {
        if self.origin_flags.load(Ordering::Relaxed) == 0 {
            return None;
        }
        Some(
            self.origin_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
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
        assert!(fp2.php_version.is_none());
    }
}
