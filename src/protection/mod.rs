use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::{HeaderMap, Method, StatusCode};
use regex::{Regex, RegexSet};
use tokio::time::Instant;

use crate::cidr::IpNet;
use crate::config::{
    BehaviorAction, BehaviorConfig, Protection, RuleLimit, RuleLimitKey, SequenceConfig,
};
use crate::decoding::{normalize_path, percent_decode_forms};
use crate::geoip::CountryCode;

mod email_drip;
use email_drip::EmailDripTracker;
pub(crate) use email_drip::EmailDripTrigger;

mod session;
pub(crate) use session::bearer_token;
use session::{SessionEvidence, SessionTaintEvidence, SessionTracker};

const SHARD_COUNT: usize = 16;
const STALE_AFTER: Duration = Duration::from_secs(600);
/// Full-table sweeps are expensive (every shard, every entry), so a flood of
/// new sources must not trigger one per request.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const GLOBAL_WINDOW: Duration = Duration::from_secs(1);
/// Bound the work one admission attempt may spend looking for an eviction
/// candidate. A full-table sweep still happens at most once per sweep interval.
const EVICT_SCAN_LIMIT: usize = 256;
/// Minimum interval between per-source rate-limit/ban log lines. Rejections
/// inside the interval are counted and reported as `suppressed` on the next
/// line, so a flood cannot turn the journal into a disk-I/O amplifier.
const THROTTLE_LOG_INTERVAL: Duration = Duration::from_secs(10);
/// Minimum interval between decoy admin-lockdown warning logs per source.
const DECOY_ADMIN_LOCK_LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum cooldown between sliding ban extensions when a banned source
/// continues polling, preventing in-flight parallel requests from compounding.
const BAN_PROBE_EXTEND_COOLDOWN: Duration = Duration::from_secs(30);
/// Maximum distinct canonical routes tracked simultaneously by the
/// distributed Under-Fire guard.
const MAX_UNDER_FIRE_ROUTES: usize = 256;
/// Constant synthetic path passed to `SequenceEntry` for decoy engagement so
/// varying trail cursors or query strings never add `SEQUENCE_VARIANT_WEIGHT`.
const DECOY_SEQUENCE_PATH: &str = "/__decoy/engagement";
/// Per-source concurrent tarpit sleep cap so one attacker cannot monopolize
/// the global tarpit concurrency budget.
const MAX_TARPIT_PER_SOURCE: u8 = 2;
/// One rate-limit token covers this many inspected body bytes. A 1 MiB body
/// therefore costs about four extra tokens on top of the admission token.
const INSPECTION_BYTES_PER_TOKEN: f64 = 256.0 * 1024.0;
const MAX_INSPECTION_COST: f64 = 64.0;

fn inspection_cost(bytes: usize) -> f64 {
    (bytes as f64 / INSPECTION_BYTES_PER_TOKEN).min(MAX_INSPECTION_COST)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    RateLimited { retry_after: Duration },
    Banned { retry_after: Duration },
    Overloaded { retry_after: Duration },
}

/// Per-source log throttle report for a rate-limit or ban decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThrottleReport {
    /// Rejections for this source since the previous emitted line.
    pub suppressed: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehaviorSignal {
    Enumeration,
    AuthAbuse,
    Scraping,
}

impl BehaviorSignal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enumeration => "enumeration",
            Self::AuthAbuse => "auth-abuse",
            Self::Scraping => "scraping",
        }
    }
}

/// Per-source outcome of recording an active decoy engagement signal.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DecoyCouplingUpdate {
    /// True when transitioning from unengaged/expired to actively engaged.
    pub newly_engaged: bool,
    /// True at most once per `sequence.short_window` when sequence coupling is enabled.
    pub record_sequence: bool,
    /// True when a cooldown-throttled admin-lockdown log line should be emitted.
    pub log_admin_lock: bool,
}

/// RAII guard releasing both global and per-source Gravity tarpit concurrency
/// slots on completion or task cancellation without taking any mutex in `Drop`.
#[derive(Debug)]
pub(crate) struct TarpitGuard {
    global: Arc<AtomicUsize>,
    per_source: Arc<AtomicU8>,
}

impl Drop for TarpitGuard {
    fn drop(&mut self) {
        self.per_source.fetch_sub(1, Ordering::AcqRel);
        self.global.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Origin-only Asymmetric Gravity decision for an actively engaged source.
#[derive(Debug)]
pub(crate) enum GravityDecision {
    Allow,
    /// Over-budget request absorbed by a bounded stealth delay (only when
    /// `tarpit_grace_requests > 0` and concurrency capacity is available).
    TarpitAllow {
        delay: Duration,
        guard: TarpitGuard,
        limit_rps: f64,
        grace_used: u8,
    },
    Throttled {
        retry_after: Duration,
        limit_rps: f64,
        log: Option<ThrottleReport>,
        tarpit: Option<(Duration, TarpitGuard)>,
    },
    Detected {
        retry_after: Duration,
        limit_rps: f64,
        log: Option<ThrottleReport>,
    },
}

/// Evidence kinds for the cross-request continuity signal. Upstream kinds are
/// recorded from the forwarded response; the others are requests Kunato itself
/// rejected, which the per-window signals deliberately ignore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceKind {
    UpstreamNotFound,
    UpstreamAuthFailure,
    RuleBlock,
    StructuralReject,
    AdminGate,
    RateLimitBan,
    SessionCountryMismatch,
    DecoyEngagement,
    SessionTaint,
}

impl SequenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UpstreamNotFound => "upstream-not-found",
            Self::UpstreamAuthFailure => "upstream-auth-failure",
            Self::RuleBlock => "rule-block",
            Self::StructuralReject => "structural-reject",
            Self::AdminGate => "admin-gate",
            Self::RateLimitBan => "rate-limit-ban",
            Self::SessionCountryMismatch => "session-country-mismatch",
            Self::DecoyEngagement => "decoy-engagement",
            Self::SessionTaint => "session-taint",
        }
    }

    fn weight(self) -> f64 {
        match self {
            Self::UpstreamNotFound => 1.0,
            Self::UpstreamAuthFailure => 2.0,
            Self::RuleBlock => 3.0,
            Self::StructuralReject => 4.0,
            Self::AdminGate => 3.0,
            Self::RateLimitBan => 6.0,
            Self::SessionCountryMismatch => 2.0,
            Self::DecoyEngagement => 4.0,
            Self::SessionTaint => 4.0,
        }
    }

    pub fn bit(self) -> u16 {
        1u16 << (self as u8)
    }
}

const SEQUENCE_VARIANT_WEIGHT: f64 = 4.0;
const SEQUENCE_CATEGORY_WEIGHT: f64 = 3.0;
const MAX_SEQUENCE_WINDOWS: u32 = 32;

#[derive(Debug)]
pub struct BehaviorFlag {
    pub signal: BehaviorSignal,
    pub action: BehaviorAction,
    pub requests: u32,
    pub not_found: u32,
    pub distinct_paths: u32,
    pub auth_failures: u32,
    pub content: u32,
    pub ban: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
pub struct GlobalAuthFlag {
    pub failures: u32,
    pub window: Duration,
    pub action: BehaviorAction,
    pub ban: Duration,
}

#[derive(Debug, Clone, Copy)]
pub struct SequenceFlag {
    pub score: f64,
    pub score_short: f64,
    pub kinds: u16,
    pub windows: u32,
    pub action: BehaviorAction,
    pub ban: Option<Duration>,
    pub fast_track: bool,
}

#[derive(Debug, Default)]
pub struct SequenceOutcome {
    pub recorded: bool,
    pub flag: Option<SequenceFlag>,
    /// Number of real-origin `RuleBlock` / `StructuralReject` hits recorded
    /// during an active Tier-2 CORS-immune decoy engagement (0 when not
    /// CORS-immune engaged).
    pub decoy_origin_blocks: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ProbingFlag {
    pub blocks: u32,
    pub distinct_probes: u32,
    pub distinct_rules: u32,
    pub action: BehaviorAction,
    pub ban: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
pub struct UnderFireFlag {
    pub route_blocks: u32,
    pub distinct_sources: u32,
    pub newly_triggered: bool,
    pub action: BehaviorAction,
    pub ban: Option<Duration>,
}

/// Cross-IP fast-ban triggered when an already-tainted session accumulates
/// `taint_fast_ban_blocks` WAF rule blocks across one or more source IPs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaintedSessionFlag {
    pub session_fingerprint: String,
    pub blocks: u32,
    pub cross_ip: bool,
    pub action: BehaviorAction,
    pub ban: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct BehaviorOutcome {
    pub observed_not_found: bool,
    pub observed_auth_failure: bool,
    pub observed_sequence: bool,
    pub source: Option<BehaviorFlag>,
    pub global: Option<GlobalAuthFlag>,
    pub sequence: Option<SequenceFlag>,
}

pub struct ProtectionState {
    shards: Vec<Mutex<Shard>>,
    rule_shards: Vec<Mutex<RuleShard>>,
    global_connections: AtomicU32,
    active_connections: AtomicU64,
    tracked_ips: AtomicUsize,
    tracked_rules: AtomicUsize,
    last_sweep: Mutex<Option<Instant>>,
    last_rule_sweep: Mutex<Option<Instant>>,
    last_failed_evict: Mutex<Option<Instant>>,
    last_rule_failed_evict: Mutex<Option<Instant>>,
    global_requests: Mutex<GlobalWindow>,
    global_auth: Mutex<GlobalAuthWindow>,
    under_fire: Mutex<UnderFireTable>,
    sessions: SessionTracker,
    email_drip: EmailDripTracker,
    tarpit_active: Arc<AtomicUsize>,
    tarpit_seq: AtomicU64,
}

impl ProtectionState {
    pub(crate) fn decoy_issue(
        &self,
        ip: IpAddr,
        config: &Protection,
        policy: crate::decoy::QuotaPolicy,
    ) -> Result<(), usize> {
        let key = tracking_key(ip, config);
        let now = Instant::now();
        let mut shard = lock(&self.shards[shard_index(key)]);
        let entry = shard.entries.get_mut(&key).ok_or(2usize)?;
        let bucket = entry
            .decoy_quota
            .get_or_insert_with(|| crate::decoy::Bucket::new(policy, now));
        if bucket.take(policy, now) {
            Ok(())
        } else {
            Err(1)
        }
    }

    pub(crate) fn decoy_reuse_log(&self, key: IpAddr) -> bool {
        let now = Instant::now();
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return true;
        };
        if entry
            .decoy_log
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(10))
        {
            return false;
        }
        entry.decoy_log = Some(now);
        true
    }

    /// Record an active decoy engagement signal for `ip` inside its existing
    /// tracked-source entry (zero extra maps). Refreshing an active engagement
    /// extends `engaged_until` without refilling the Gravity token bucket, so
    /// alternating decoy and origin requests cannot synthesize extra origin
    /// bursts.
    pub(crate) fn record_decoy_engagement(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
        cors_immune: bool,
    ) -> DecoyCouplingUpdate {
        if !config.enabled
            || !coupling.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return DecoyCouplingUpdate::default();
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return DecoyCouplingUpdate::default();
        };
        entry.last_seen = now;
        let expires = now + coupling.engagement_ttl;
        let mut update = DecoyCouplingUpdate::default();
        let state = match entry.decoy_coupling.as_mut() {
            Some(existing)
                if existing.engaged_until > now
                    && now.saturating_duration_since(existing.engaged_at)
                        < coupling.engagement_ttl =>
            {
                existing.engaged_at = now;
                existing.engaged_until = expires;
                if cors_immune && !existing.cors_immune {
                    existing.cors_immune = true;
                    // Upgrading to Tier-2 clamps any remaining Tier-1 burst
                    // down to the stricter Tier-2 cap without refilling.
                    existing.gravity_tokens = existing
                        .gravity_tokens
                        .min(coupling.gravity.effective_confirmed_burst());
                }
                existing
            }
            _ => {
                update.newly_engaged = true;
                let initial_burst = if cors_immune {
                    coupling.gravity.effective_confirmed_burst()
                } else {
                    coupling.gravity.burst
                };
                entry.decoy_coupling.insert(DecoyCouplingEntry {
                    engaged_at: now,
                    engaged_until: expires,
                    cors_immune,
                    gravity_tokens: initial_burst,
                    gravity_last_refill: now,
                    gravity_log_at: None,
                    gravity_log_suppressed: 0,
                    tarpit_grace_used: 0,
                    tarpit_active: Arc::new(AtomicU8::new(0)),
                    sequence_window_start: None,
                    last_admin_lock_log: None,
                    origin_blocks: 0,
                })
            }
        };
        if coupling.sequence.enabled
            && config.behavior.enabled
            && config.behavior.sequence.enabled
            && state.sequence_window_start.is_none_or(|start| {
                now.saturating_duration_since(start) >= config.behavior.sequence.short_window
            })
        {
            state.sequence_window_start = Some(now);
            update.record_sequence = true;
        }
        if coupling.lock_admin_access.enabled
            && cors_immune
            && state.last_admin_lock_log.is_none_or(|last| {
                now.saturating_duration_since(last) >= DECOY_ADMIN_LOCK_LOG_INTERVAL
            })
        {
            state.last_admin_lock_log = Some(now);
            update.log_admin_lock = true;
        }
        update
    }

    /// Inherit Tier-2 CORS-immune decoy engagement onto `ip` from a tainted
    /// session cookie or bearer token across IP rotation. Unlike direct decoy
    /// engagement, this leaves `sequence_window_start` untouched so clean
    /// requests only record `SequenceKind::SessionTaint` (avoiding double-
    /// counting two dimensions from one taint signal), while still arming
    /// Tier-2 Gravity, Shadow eligibility, Oracle Degradation, and fast-ban
    /// tracking for subsequent attacks.
    pub(crate) fn inherit_decoy_engagement(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
    ) -> bool {
        if !config.enabled
            || !coupling.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return false;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return false;
        };
        entry.last_seen = now;
        let expires = now + coupling.engagement_ttl;
        match entry.decoy_coupling.as_mut() {
            Some(existing)
                if existing.engaged_until > now
                    && now.saturating_duration_since(existing.engaged_at)
                        < coupling.engagement_ttl =>
            {
                existing.engaged_at = now;
                existing.engaged_until = expires;
                if !existing.cors_immune {
                    existing.cors_immune = true;
                    existing.gravity_tokens = existing
                        .gravity_tokens
                        .min(coupling.gravity.effective_confirmed_burst());
                }
                false
            }
            _ => {
                entry.decoy_coupling = Some(DecoyCouplingEntry {
                    engaged_at: now,
                    engaged_until: expires,
                    cors_immune: true,
                    gravity_tokens: coupling.gravity.effective_confirmed_burst(),
                    gravity_last_refill: now,
                    gravity_log_at: None,
                    gravity_log_suppressed: 0,
                    tarpit_grace_used: 0,
                    tarpit_active: Arc::new(AtomicU8::new(0)),
                    sequence_window_start: None,
                    last_admin_lock_log: None,
                    origin_blocks: 0,
                });
                true
            }
        }
    }

    /// Return whether `ip` holds an active decoy engagement qualifying for
    /// Shadow Reality isolation. Allowlisted sources and expired engagements
    /// always return `false`.
    pub(crate) fn is_shadow_qualified(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
        require_cors_immune: bool,
    ) -> bool {
        if !config.enabled
            || !coupling.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return false;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get(&key) else {
            return false;
        };
        let Some(state) = entry.decoy_coupling.as_ref() else {
            return false;
        };
        state.engaged_until > now
            && now.saturating_duration_since(state.engaged_at) < coupling.engagement_ttl
            && (!require_cors_immune || state.cors_immune)
    }

    /// Return whether `ip` is currently actively decoy-engaged or under a
    /// temporary ban. Used by stealth error-page selection so active attackers
    /// cannot fingerprint Kunato via branded error pages or `/__kunato/error.png`.
    pub(crate) fn is_engaged_or_banned(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
    ) -> bool {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return false;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get(&key) else {
            return false;
        };
        if entry.banned_until.is_some_and(|until| until > now) {
            return true;
        }
        coupling.enabled
            && entry.decoy_coupling.as_ref().is_some_and(|state| {
                state.engaged_until > now
                    && now.saturating_duration_since(state.engaged_at) < coupling.engagement_ttl
            })
    }

    /// Check the origin-only Asymmetric Gravity token bucket for an engaged
    /// source. Decoy-owned routes never call this check, and rejections never
    /// increment hard rate-limit ban violations. Tier-2 CORS-immune engaged
    /// sources automatically drop to the tighter `confirmed_*` rate and burst,
    /// and mutating HTTP methods pay `mutation_cost` tokens.
    pub(crate) fn check_decoy_gravity(
        &self,
        ip: IpAddr,
        method: &Method,
        path: &str,
        upgrade: bool,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
    ) -> GravityDecision {
        if !config.enabled
            || !coupling.enabled
            || !coupling.gravity.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return GravityDecision::Allow;
        }
        if coupling.gravity.exempt_static
            && !upgrade
            && matches!(*method, Method::GET | Method::HEAD)
            && all_path_forms_static(path)
        {
            return GravityDecision::Allow;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return GravityDecision::Allow;
        };
        let Some(state) = entry.decoy_coupling.as_mut() else {
            return GravityDecision::Allow;
        };
        if state.engaged_until <= now
            || now.saturating_duration_since(state.engaged_at) >= coupling.engagement_ttl
        {
            entry.decoy_coupling = None;
            return GravityDecision::Allow;
        }
        let (rps, burst) = if state.cors_immune {
            (
                coupling.gravity.effective_confirmed_rps(),
                coupling.gravity.effective_confirmed_burst(),
            )
        } else {
            (coupling.gravity.requests_per_second, coupling.gravity.burst)
        };
        let elapsed = now
            .saturating_duration_since(state.gravity_last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            state.gravity_tokens = (state.gravity_tokens + elapsed * rps).min(burst);
            state.gravity_last_refill = now;
        } else {
            state.gravity_tokens = state.gravity_tokens.min(burst);
        }
        let cost = if matches!(
            *method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ) {
            coupling.gravity.mutation_cost.min(burst)
        } else {
            1.0
        };
        if state.gravity_tokens >= cost {
            state.gravity_tokens -= cost;
            state.tarpit_grace_used = 0;
            return GravityDecision::Allow;
        }
        let deficit = (cost - state.gravity_tokens).max(0.001);
        let retry_after = Duration::try_from_secs_f64(deficit / rps)
            .unwrap_or(Duration::from_secs(1))
            .max(Duration::from_millis(1));
        if config.mode.is_blocking() {
            if coupling.gravity.tarpit_grace_requests > 0
                && state.tarpit_grace_used < coupling.gravity.tarpit_grace_requests
                && let Some((delay, guard)) =
                    self.try_acquire_tarpit(&state.tarpit_active, &coupling.gravity)
            {
                state.tarpit_grace_used = state.tarpit_grace_used.saturating_add(1);
                return GravityDecision::TarpitAllow {
                    delay,
                    guard,
                    limit_rps: rps,
                    grace_used: state.tarpit_grace_used,
                };
            }
            let log = if state
                .gravity_log_at
                .is_none_or(|last| now.saturating_duration_since(last) >= THROTTLE_LOG_INTERVAL)
            {
                let suppressed = std::mem::take(&mut state.gravity_log_suppressed);
                state.gravity_log_at = Some(now);
                Some(ThrottleReport { suppressed })
            } else {
                state.gravity_log_suppressed = state.gravity_log_suppressed.saturating_add(1);
                None
            };
            let tarpit = self.try_acquire_tarpit(&state.tarpit_active, &coupling.gravity);
            GravityDecision::Throttled {
                retry_after,
                limit_rps: rps,
                log,
                tarpit,
            }
        } else {
            let log = if state
                .gravity_log_at
                .is_none_or(|last| now.saturating_duration_since(last) >= THROTTLE_LOG_INTERVAL)
            {
                let suppressed = std::mem::take(&mut state.gravity_log_suppressed);
                state.gravity_log_at = Some(now);
                Some(ThrottleReport { suppressed })
            } else {
                state.gravity_log_suppressed = state.gravity_log_suppressed.saturating_add(1);
                None
            };
            GravityDecision::Detected {
                retry_after,
                limit_rps: rps,
                log,
            }
        }
    }

    fn try_acquire_tarpit(
        &self,
        per_source: &Arc<AtomicU8>,
        gravity: &crate::decoy::config::Gravity,
    ) -> Option<(Duration, TarpitGuard)> {
        if gravity.tarpit_max_delay.is_zero() || gravity.tarpit_max_concurrent == 0 {
            return None;
        }
        self.tarpit_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < gravity.tarpit_max_concurrent).then_some(cur + 1)
            })
            .ok()?;
        if per_source
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < MAX_TARPIT_PER_SOURCE).then_some(cur + 1)
            })
            .is_err()
        {
            self.tarpit_active.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let delay = self.jitter_tarpit_delay(gravity.tarpit_min_delay, gravity.tarpit_max_delay);
        Some((
            delay,
            TarpitGuard {
                global: Arc::clone(&self.tarpit_active),
                per_source: Arc::clone(per_source),
            },
        ))
    }

    fn jitter_tarpit_delay(&self, min: Duration, max: Duration) -> Duration {
        let min_ms = u64::try_from(min.as_millis()).unwrap_or(u64::MAX);
        let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
        if max_ms <= min_ms {
            return min;
        }
        let span = max_ms - min_ms + 1;
        let mut x = self
            .tarpit_seq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        Duration::from_millis(min_ms + (x % span))
    }

    #[cfg(test)]
    pub(crate) fn tarpit_active_count(&self) -> usize {
        self.tarpit_active.load(Ordering::Acquire)
    }

    /// Deduct `block_penalty` Gravity tokens from an actively engaged source
    /// when a real-origin request triggers a WAF rule block or structural
    /// rejection, turning iterative bypass probing into an immediate cooldown.
    pub(crate) fn penalize_decoy_gravity(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
    ) {
        if !config.enabled
            || !config.mode.is_blocking()
            || !coupling.enabled
            || !coupling.gravity.enabled
            || coupling.gravity.block_penalty <= 0.0
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return;
        };
        let Some(state) = entry.decoy_coupling.as_mut() else {
            return;
        };
        if state.engaged_until <= now
            || now.saturating_duration_since(state.engaged_at) >= coupling.engagement_ttl
        {
            return;
        }
        let burst = if state.cors_immune {
            coupling.gravity.effective_confirmed_burst()
        } else {
            coupling.gravity.burst
        };
        state.gravity_tokens = (state.gravity_tokens - coupling.gravity.block_penalty).max(-burst);
        state.gravity_last_refill = now;
    }

    /// Record a deduplicated `SequenceKind::DecoyEngagement` dimension using a
    /// fixed synthetic path and configurable weight so decoy activity alone
    /// cannot inflate `score_long` or add `SEQUENCE_VARIANT_WEIGHT`.
    pub(crate) fn observe_decoy_sequence(
        &self,
        ip: IpAddr,
        config: &Protection,
        weight: f64,
    ) -> SequenceOutcome {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.sequence.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return SequenceOutcome::default();
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return SequenceOutcome::default();
        };
        if entry.banned_until.is_some_and(|until| until > now) {
            return SequenceOutcome::default();
        }
        entry.sequence.ban_recorded = false;
        let flag = apply_sequence_weighted(
            entry,
            config,
            now,
            SequenceKind::DecoyEngagement,
            DECOY_SEQUENCE_PATH,
            None,
            weight,
            false,
        );
        SequenceOutcome {
            recorded: true,
            flag,
            decoy_origin_blocks: 0,
        }
    }

    pub fn new() -> Self {
        let shards = (0..SHARD_COUNT)
            .map(|_| Mutex::new(Shard::default()))
            .collect();
        let rule_shards = (0..SHARD_COUNT)
            .map(|_| Mutex::new(RuleShard::default()))
            .collect();
        Self {
            shards,
            rule_shards,
            global_connections: AtomicU32::new(0),
            active_connections: AtomicU64::new(0),
            tracked_ips: AtomicUsize::new(0),
            tracked_rules: AtomicUsize::new(0),
            last_sweep: Mutex::new(None),
            last_rule_sweep: Mutex::new(None),
            last_failed_evict: Mutex::new(None),
            last_rule_failed_evict: Mutex::new(None),
            global_requests: Mutex::new(GlobalWindow {
                started: Instant::now(),
                count: 0.0,
            }),
            global_auth: Mutex::new(GlobalAuthWindow {
                started: Instant::now(),
                failures: 0,
                logged: false,
                blocked_until: None,
            }),
            under_fire: Mutex::new(UnderFireTable::default()),
            sessions: SessionTracker::new(),
            email_drip: EmailDripTracker::new(),
            tarpit_active: Arc::new(AtomicUsize::new(0)),
            tarpit_seq: AtomicU64::new(1),
        }
    }

    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    pub(crate) fn observe_session_request(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        country: Option<CountryCode>,
        config: &Protection,
    ) -> Option<SessionEvidence> {
        if !config.enabled || !config.behavior.enabled || !config.behavior.session.enabled {
            return None;
        }
        self.sessions
            .observe_request(host, cookies, country?, &config.behavior.session)
    }

    pub(crate) fn observe_session_response(
        &self,
        host: &str,
        headers: &HeaderMap,
        country: Option<CountryCode>,
        config: &Protection,
    ) {
        if !config.enabled || !config.behavior.enabled || !config.behavior.session.enabled {
            return;
        }
        if let Some(country) = country {
            self.sessions
                .observe_response(host, headers, country, &config.behavior.session);
        }
    }

    /// Taint the request's tracked session cookie and/or bearer token so
    /// sibling workers using the same credential from another IP inherit
    /// cross-IP continuity evidence (and, when `decoy_cors_immune` is true,
    /// Tier-2 decoy coupling).
    pub(crate) fn taint_session(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        ip: IpAddr,
        config: &Protection,
        decoy_cors_immune: bool,
    ) {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.session.enabled
            || config.behavior.session.taint_ttl.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return;
        }
        let key = tracking_key(ip, config);
        self.sessions.taint_session(
            host,
            cookies,
            bearer,
            key,
            &config.behavior.session,
            decoy_cors_immune,
        );
    }

    /// Check whether `ip` is presenting a session cookie or bearer token
    /// tainted by a different source IP.
    pub(crate) fn observe_session_taint(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        ip: IpAddr,
        config: &Protection,
    ) -> Option<SessionTaintEvidence> {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.session.enabled
            || config.behavior.session.taint_ttl.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return None;
        }
        let key = tracking_key(ip, config);
        self.sessions
            .observe_taint(host, cookies, bearer, key, &config.behavior.session)
    }

    /// Check whether `ip` is presenting a decoy-tainted session cookie or
    /// bearer token from another IP so it should immediately inherit Tier-2
    /// decoy coupling at request head.
    pub(crate) fn propagate_decoy_session_taint(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        ip: IpAddr,
        config: &Protection,
    ) -> Option<SessionTaintEvidence> {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.session.enabled
            || !config.behavior.session.propagate_decoy_coupling
            || config.behavior.session.taint_ttl.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return None;
        }
        let key = tracking_key(ip, config);
        self.sessions
            .propagate_decoy_taint(host, cookies, bearer, key, &config.behavior.session)
    }

    /// Bind an authenticated session cookie or bearer token presented by an
    /// already Tier-2 CORS-immune decoy-engaged IP so a subsequent IP rotation
    /// inherits engagement immediately on the first request.
    pub(crate) fn bind_engaged_ip_session_taint(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        ip: IpAddr,
        config: &Protection,
    ) -> Option<SessionTaintEvidence> {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.session.enabled
            || !config.behavior.session.propagate_decoy_coupling
            || config.behavior.session.taint_ttl.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return None;
        }
        let key = tracking_key(ip, config);
        self.sessions.bind_decoy_taint_if_absent(
            host,
            cookies,
            bearer,
            key,
            &config.behavior.session,
        )
    }

    /// Remember the hashed session cookie / Bearer token keys observed on a
    /// request from `ip` inside a small per-IP ring buffer (`<= 4` entries) so
    /// a later high-confidence attacker confirmation on an unauthenticated
    /// request from the same IP can retroactively taint those credentials.
    pub(crate) fn record_recent_session(
        &self,
        ip: IpAddr,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        config: &Protection,
    ) {
        self.record_recent_session_at(ip, host, cookies, bearer, config, Instant::now());
    }

    fn record_recent_session_at(
        &self,
        ip: IpAddr,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        config: &Protection,
        now: Instant,
    ) {
        let session_cfg = &config.behavior.session;
        if !config.enabled
            || !config.behavior.enabled
            || !session_cfg.enabled
            || session_cfg.taint_ttl.is_zero()
            || session_cfg.retroactive_taint_window.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return;
        }
        let keys = SessionTracker::request_taint_keys(host, cookies, bearer, session_cfg);
        if keys.is_empty() {
            return;
        }
        let window = session_cfg.retroactive_taint_window;
        let ip_key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(ip_key)]);
        let Some(entry) = shard.entries.get_mut(&ip_key) else {
            return;
        };
        entry
            .recent_sessions
            .retain(|item| now.saturating_duration_since(item.seen_at) <= window);
        for (key, identity) in keys {
            if let Some(existing) = entry.recent_sessions.iter_mut().find(|r| r.key == key) {
                existing.seen_at = now;
            } else if entry.recent_sessions.len() < MAX_RECENT_SESSIONS_PER_IP {
                entry.recent_sessions.push(RecentSession {
                    key,
                    identity,
                    seen_at: now,
                });
            } else if let Some(oldest) = entry.recent_sessions.iter_mut().min_by_key(|r| r.seen_at)
            {
                *oldest = RecentSession {
                    key,
                    identity,
                    seen_at: now,
                };
            }
        }
    }

    /// Retroactively taint any unexpired recent authenticated sessions
    /// previously observed from `ip` within `retroactive_taint_window`.
    /// Copies the bounded key list out of the IP shard before locking
    /// `SessionTracker` shards to guarantee deadlock-free lock ordering.
    pub(crate) fn taint_recent_sessions(
        &self,
        ip: IpAddr,
        config: &Protection,
        decoy_cors_immune: bool,
    ) -> Vec<SessionTaintEvidence> {
        self.taint_recent_sessions_at(ip, config, decoy_cors_immune, Instant::now())
    }

    fn taint_recent_sessions_at(
        &self,
        ip: IpAddr,
        config: &Protection,
        decoy_cors_immune: bool,
        now: Instant,
    ) -> Vec<SessionTaintEvidence> {
        let session_cfg = &config.behavior.session;
        if !config.enabled
            || !config.behavior.enabled
            || !session_cfg.enabled
            || session_cfg.taint_ttl.is_zero()
            || session_cfg.retroactive_taint_window.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return Vec::new();
        }
        let window = session_cfg.retroactive_taint_window;
        let ip_key = tracking_key(ip, config);
        let recent_keys: Vec<([u8; 16], [u8; 16])> = {
            let mut shard = lock(&self.shards[shard_index(ip_key)]);
            let Some(entry) = shard.entries.get_mut(&ip_key) else {
                return Vec::new();
            };
            entry
                .recent_sessions
                .retain(|item| now.saturating_duration_since(item.seen_at) <= window);
            entry
                .recent_sessions
                .iter()
                .map(|item| (item.key, item.identity))
                .collect()
        };
        if recent_keys.is_empty() {
            return Vec::new();
        }
        self.sessions
            .taint_keys_if_needed(&recent_keys, ip_key, session_cfg, decoy_cors_immune)
    }

    /// Record distinct lowercased email hashes observed on a non-operator
    /// response into bounded per-IP, per-session (Bearer/Cookie), and
    /// normalized-route cumulative drip trackers. Returns a trigger once any
    /// budget or distributed route circuit breaker is exceeded.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_response_emails(
        &self,
        ip: IpAddr,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        path: &str,
        email_hashes: &[u64],
        protection: &Protection,
        drip: &crate::config::EmailDrip,
    ) -> Option<EmailDripTrigger> {
        if !drip.is_active() || email_hashes.is_empty() {
            return None;
        }
        let ip_key = tracking_key(ip, protection);
        let session_keys =
            SessionTracker::credential_keys(host, cookies, bearer, &protection.behavior.session);
        self.email_drip
            .observe(ip_key, &session_keys, host, path, email_hashes, drip)
    }

    /// Return whether `ip` (or its active request session credential) is
    /// confirmed as an attacker for gated response-phase DLP (`scope: engaged`).
    ///
    /// Returns `false` when protection is disabled or `ip` is allowlisted.
    /// Otherwise returns `true` when any of the following hold:
    /// 1. `decoy_active` and `ip` holds an active Tier-2 CORS-immune decoy
    ///    engagement (including one inherited across IP rotation),
    /// 2. `include_probing` is true and `ip` is confirmed by iterative evasion
    ///    probing or route-scoped under-fire (`probing_origin_blocks > 0`), or
    /// 3. the request carries an actively tainted session cookie or Bearer
    ///    token (any taint when `include_probing` is true; only Tier-2
    ///    decoy-tainted credentials when `include_probing` is false).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn is_confirmed_attacker_for_dlp(
        &self,
        ip: IpAddr,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        config: &Protection,
        coupling: &crate::decoy::config::Coupling,
        decoy_active: bool,
        include_probing: bool,
    ) -> bool {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return false;
        }
        if decoy_active && self.is_shadow_qualified(ip, config, coupling, true) {
            return true;
        }
        if include_probing && self.probing_origin_blocks(ip, config) > 0 {
            return true;
        }
        config.behavior.enabled
            && config.behavior.session.enabled
            && !config.behavior.session.taint_ttl.is_zero()
            && self.sessions.has_active_taint(
                host,
                cookies,
                bearer,
                &config.behavior.session,
                !include_probing,
            )
    }

    /// Observe a WAF rule block on a request carrying a tracked session cookie
    /// or bearer token. If the credential is already tainted, increments its
    /// cross-IP block count, extends its taint TTL, and immediately fast-bans
    /// the offending source IP once `taint_fast_ban_blocks` is reached
    /// (honoring `sequence.action`, `sequence.ban`, `mode: detection`, and
    /// `protection.allowlist`). Clean requests never call this hook and never
    /// ban on their own.
    pub(crate) fn observe_tainted_session_block(
        &self,
        host: &str,
        cookies: &[(Cow<'_, str>, Cow<'_, str>)],
        bearer: Option<&str>,
        ip: IpAddr,
        config: &Protection,
    ) -> (u32, Option<TaintedSessionFlag>) {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.session.enabled
            || config.behavior.session.taint_ttl.is_zero()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return (0, None);
        }
        let key = tracking_key(ip, config);
        let Some(hit) = self.sessions.record_tainted_block(
            host,
            cookies,
            bearer,
            key,
            &config.behavior.session,
        ) else {
            return (0, None);
        };
        let threshold = config.behavior.session.taint_fast_ban_blocks;
        if threshold == 0 || hit.blocks < threshold {
            return (hit.blocks, None);
        }
        let now = Instant::now();
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return (hit.blocks, None);
        };
        if entry.banned_until.is_some_and(|until| until > now) {
            return (hit.blocks, None);
        }
        let action = config.behavior.sequence.action;
        let ban = if action == BehaviorAction::Block && config.mode.is_blocking() {
            Some(apply_duration_ban(
                entry,
                config,
                config.behavior.sequence.ban,
                now,
            ))
        } else {
            None
        };
        let flag = TaintedSessionFlag {
            session_fingerprint: hit.fingerprint(),
            blocks: hit.blocks,
            cross_ip: hit.cross_ip,
            action,
            ban,
        };
        (hit.blocks, Some(flag))
    }

    /// Compute the wire `Retry-After` duration for a banned `429` response.
    /// Internal logs keep the exact remaining ban duration, while the HTTP
    /// header can be decoupled into a jittered range so automated Planners
    /// cannot schedule synchronized post-ban waves.
    pub fn wire_ban_retry_after(
        &self,
        ip: IpAddr,
        config: &Protection,
        actual: Duration,
    ) -> Duration {
        if !config.ban.obfuscate_retry_after || actual <= config.ban.retry_after_min {
            return actual;
        }
        let min_secs = config.ban.retry_after_min.as_secs().max(1);
        let max_cap = config.ban.max_duration.as_secs().max(1);
        let max_secs = config
            .ban
            .retry_after_max
            .as_secs()
            .min(max_cap)
            .max(min_secs);
        let span = max_secs.saturating_sub(min_secs).saturating_add(1);
        let key = tracking_key(ip, config);
        let ban_count = {
            let shard = lock(&self.shards[shard_index(key)]);
            shard
                .entries
                .get(&key)
                .map(|entry| entry.ban_count)
                .unwrap_or(0)
        };
        let bucket = crate::decoy::metrics::now_unix() / 10;
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        match key {
            IpAddr::V4(v4) => {
                for b in v4.octets() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
            IpAddr::V6(v6) => {
                for b in v6.octets() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
        }
        h ^= u64::from(ban_count).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= bucket.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let offset = mix64(h) % span;
        Duration::from_secs(min_secs.saturating_add(offset))
    }

    pub fn check_request(&self, ip: IpAddr, config: &Protection) -> Decision {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return Decision::Allow;
        }

        if let Some(decision) = self.check_client(tracking_key(ip, config), config, 1.0) {
            return decision;
        }

        self.check_global(config, 1.0)
    }

    /// Charge the source for inspecting a body of `bytes` bytes. Admission has
    /// already paid one token, so this only bills the extra inspection work;
    /// large bodies therefore consume the rate budget faster than small ones.
    pub fn charge_inspection(&self, ip: IpAddr, config: &Protection, bytes: usize) -> Decision {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return Decision::Allow;
        }

        let cost = inspection_cost(bytes);
        if cost <= 0.0 {
            return Decision::Allow;
        }
        if let Some(decision) = self.check_client(tracking_key(ip, config), config, cost) {
            return decision;
        }

        self.check_global(config, cost)
    }

    /// Ban-only check for callers that need to reject a banned source without
    /// consuming rate budget. Normal request handling uses the full admission
    /// check, which also charges the rate budget.
    pub fn check_banned(&self, ip: IpAddr, config: &Protection) -> Option<Decision> {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return None;
        }

        let key = tracking_key(ip, config);
        let now = Instant::now();
        let mut shard = lock(&self.shards[shard_index(key)]);
        let entry = shard.entries.get_mut(&key)?;
        let until = entry.banned_until?;
        if now < until {
            Some(Decision::Banned {
                retry_after: until.saturating_duration_since(now),
            })
        } else {
            entry.banned_until = None;
            entry.ban_started = None;
            entry.ban_last_extended = None;
            entry.violations = 0;
            entry.window_start = now;
            entry.throttle = ThrottleLog::default();
            None
        }
    }

    /// Return a report when this rejection should be logged. Repeated
    /// rate-limit or ban decisions for one source are aggregated so a flood
    /// produces at most one line per [`THROTTLE_LOG_INTERVAL`].
    pub(crate) fn record_throttle(
        &self,
        ip: IpAddr,
        config: &Protection,
        decision: Decision,
    ) -> Option<ThrottleReport> {
        self.record_throttle_at(ip, config, decision, Instant::now())
    }

    fn record_throttle_at(
        &self,
        ip: IpAddr,
        config: &Protection,
        decision: Decision,
        now: Instant,
    ) -> Option<ThrottleReport> {
        let kind = match decision {
            Decision::RateLimited { .. } => ThrottleKind::RateLimited,
            Decision::Banned { .. } => ThrottleKind::Ban,
            _ => return None,
        };
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return None;
        }

        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return Some(ThrottleReport { suppressed: 0 });
        };

        let log = &mut entry.throttle;
        let interval_elapsed = log
            .last_at
            .is_none_or(|last| now.saturating_duration_since(last) >= THROTTLE_LOG_INTERVAL);
        // A new ban is important enough to bypass the interval once, even when
        // the same source was rate-limited immediately before it.
        let should_log = match kind {
            ThrottleKind::Ban if !log.last_was_ban => true,
            _ => interval_elapsed,
        };
        if !should_log {
            log.suppressed = log.suppressed.saturating_add(1);
            return None;
        }
        let suppressed = std::mem::take(&mut log.suppressed);
        log.last_at = Some(now);
        log.last_was_ban = kind == ThrottleKind::Ban;
        Some(ThrottleReport { suppressed })
    }

    /// Whether this upstream response matches a configured authentication
    /// success outcome. This is independent of enforcement: it only feeds the
    /// bounded success measurement used by the EDR, and it honors the same
    /// protection and allowlist boundary as the failure signals.
    pub(crate) fn auth_success(
        &self,
        ip: IpAddr,
        method: &Method,
        path: &str,
        status: StatusCode,
        config: &Protection,
    ) -> bool {
        let behavior = &config.behavior;
        if !config.enabled
            || !behavior.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
            || behavior.auth.success.is_empty()
            || !(behavior.auth.enabled || behavior.global_auth.enabled)
        {
            return false;
        }
        let status = status.as_u16();
        behavior.auth.success.iter().any(|endpoint| {
            endpoint.accepts_outcome(method, status)
                && auth_success_path_matches(&endpoint.path, path)
        })
    }

    /// Observe an upstream response for the behavioral signals. The returned
    /// outcome tells the proxy layer which counters to increment and which
    /// flags to log. Local responses (rule blocks, errors) are never passed
    /// here.
    pub fn observe_response(
        &self,
        ip: IpAddr,
        path: &str,
        status: StatusCode,
        config: &Protection,
    ) -> BehaviorOutcome {
        self.observe_response_with_context(ip, path, status, config, false, false)
    }

    /// Context-aware behavioral observation supporting SPA `200 text/html`
    /// soft-404 enumeration (`soft_404`) and meta-framework prefetch exemption
    /// from `behavior.scraping` (`framework_prefetch`).
    pub fn observe_response_with_context(
        &self,
        ip: IpAddr,
        path: &str,
        status: StatusCode,
        config: &Protection,
        soft_404: bool,
        framework_prefetch: bool,
    ) -> BehaviorOutcome {
        let behavior = &config.behavior;
        if !config.enabled
            || !behavior.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return BehaviorOutcome::default();
        }

        let enumeration_enabled = behavior.enumeration.enabled;
        let auth_enabled = behavior.auth.enabled;
        let scraping_enabled = behavior.scraping.enabled;
        let global_enabled = behavior.global_auth.enabled;
        let auth_failure = (status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN)
            && (auth_enabled || global_enabled)
            && auth_path_matches(&behavior.auth.paths, path);
        let sequence_enabled = behavior.sequence.enabled;
        let enumeration_not_found = status == StatusCode::NOT_FOUND
            || (behavior.enumeration.count_server_errors && status.is_server_error())
            || (soft_404 && behavior.enumeration.detect_spa_soft_404);
        let sequence_not_found = status == StatusCode::NOT_FOUND
            || (soft_404 && behavior.enumeration.detect_spa_soft_404);

        if !enumeration_enabled && !auth_failure && !scraping_enabled && !sequence_enabled {
            return BehaviorOutcome::default();
        }

        let mut outcome = BehaviorOutcome::default();
        let now = Instant::now();
        let key = tracking_key(ip, config);

        {
            let mut shard = lock(&self.shards[shard_index(key)]);
            let Some(entry) = shard.entries.get_mut(&key) else {
                drop(shard);
                self.observe_global_auth(auth_failure, now, config, &mut outcome);
                return outcome;
            };

            if entry.banned_until.is_some_and(|until| until > now) {
                return outcome;
            }

            entry.last_seen = now;
            entry.behavior.roll(now, behavior.window);

            if enumeration_enabled {
                entry.behavior.requests = entry.behavior.requests.saturating_add(1);
                let normalized = normalize_path(path);
                let normalized = normalized.as_deref().unwrap_or(path);
                if !all_path_forms_static(path) {
                    if enumeration_not_found {
                        entry.behavior.not_found = entry.behavior.not_found.saturating_add(1);
                        entry.behavior.add_path(normalized);
                        outcome.observed_not_found = true;
                    } else {
                        entry.behavior.add_non_404_path(normalized);
                    }
                }
            }

            if scraping_enabled
                && status == StatusCode::OK
                && !enumeration_not_found
                && !framework_prefetch
                && !all_path_forms_static(path)
            {
                let normalized = normalize_path(path);
                let normalized = normalized.as_deref().unwrap_or(path);
                entry.behavior.content = entry.behavior.content.saturating_add(1);
                entry.behavior.add_content_path(normalized);
            }

            if auth_enabled && auth_failure {
                entry.behavior.auth_failures = entry.behavior.auth_failures.saturating_add(1);
                outcome.observed_auth_failure = true;
            }
            if global_enabled && auth_failure {
                entry.behavior.global_auth_failures =
                    entry.behavior.global_auth_failures.saturating_add(1);
            }

            if enumeration_enabled
                && entry.behavior.flags & BehaviorEntry::ENUMERATION_FLAG == 0
                && enumeration_flagged(entry, behavior)
            {
                entry.behavior.flags |= BehaviorEntry::ENUMERATION_FLAG;
                let mut flag = BehaviorFlag {
                    signal: BehaviorSignal::Enumeration,
                    action: behavior.enumeration.action,
                    requests: entry.behavior.requests,
                    not_found: entry.behavior.not_found,
                    distinct_paths: entry.behavior.distinct_paths(),
                    auth_failures: entry.behavior.auth_failures,
                    content: entry.behavior.content,
                    ban: None,
                };
                if behavior.enumeration.action == BehaviorAction::Block && config.mode.is_blocking()
                {
                    flag.ban = Some(apply_behavior_ban(entry, config, now));
                    entry.behavior.reset(now);
                    entry.sequence.reset(now);
                }
                outcome.source = Some(flag);
            }

            if auth_enabled
                && auth_failure
                && entry.behavior.flags & BehaviorEntry::AUTH_FLAG == 0
                && entry.behavior.auth_failures >= behavior.auth.min_failures
            {
                entry.behavior.flags |= BehaviorEntry::AUTH_FLAG;
                let mut flag = BehaviorFlag {
                    signal: BehaviorSignal::AuthAbuse,
                    action: behavior.auth.action,
                    requests: entry.behavior.requests,
                    not_found: entry.behavior.not_found,
                    distinct_paths: entry.behavior.distinct_paths(),
                    auth_failures: entry.behavior.auth_failures,
                    content: entry.behavior.content,
                    ban: None,
                };
                if behavior.auth.action == BehaviorAction::Block && config.mode.is_blocking() {
                    flag.ban = Some(apply_behavior_ban(entry, config, now));
                    entry.behavior.reset(now);
                    entry.sequence.reset(now);
                }
                outcome.source = Some(flag);
            }

            if scraping_enabled
                && entry.behavior.flags & BehaviorEntry::SCRAPING_FLAG == 0
                && entry.behavior.content >= behavior.scraping.min_requests
                && entry.behavior.distinct_content_paths() >= behavior.scraping.distinct_paths
            {
                entry.behavior.flags |= BehaviorEntry::SCRAPING_FLAG;
                let mut flag = BehaviorFlag {
                    signal: BehaviorSignal::Scraping,
                    action: behavior.scraping.action,
                    requests: entry.behavior.requests,
                    not_found: entry.behavior.not_found,
                    distinct_paths: entry.behavior.distinct_content_paths(),
                    auth_failures: entry.behavior.auth_failures,
                    content: entry.behavior.content,
                    ban: None,
                };
                if behavior.scraping.action == BehaviorAction::Block && config.mode.is_blocking() {
                    flag.ban = Some(apply_behavior_ban(entry, config, now));
                    entry.behavior.reset(now);
                    entry.sequence.reset(now);
                }
                outcome.source = Some(flag);
            }

            if sequence_enabled && entry.banned_until.is_none_or(|until| until <= now) {
                let kind = if sequence_not_found && !all_path_forms_static(path) {
                    Some(SequenceKind::UpstreamNotFound)
                } else if auth_failure {
                    Some(SequenceKind::UpstreamAuthFailure)
                } else {
                    None
                };
                if let Some(kind) = kind {
                    outcome.observed_sequence = true;
                    outcome.sequence = apply_sequence(entry, config, now, kind, path, None);
                }
            }
        }

        self.observe_global_auth(auth_failure, now, config, &mut outcome);
        outcome
    }

    fn observe_global_auth(
        &self,
        auth_failure: bool,
        now: Instant,
        config: &Protection,
        outcome: &mut BehaviorOutcome,
    ) {
        if !auth_failure || !config.behavior.global_auth.enabled {
            return;
        }

        outcome.observed_auth_failure = true;
        let mut window = lock(&self.global_auth);
        if now.saturating_duration_since(window.started) >= config.behavior.global_auth.window {
            window.started = now;
            window.failures = 0;
            window.logged = false;
        }
        window.failures = window.failures.saturating_add(1);
        if !window.logged && window.failures >= config.behavior.global_auth.min_failures {
            window.logged = true;
            if config.behavior.global_auth.action == BehaviorAction::Block
                && config.mode.is_blocking()
            {
                window.blocked_until = Some(now + config.behavior.global_auth.ban);
            }
            outcome.global = Some(GlobalAuthFlag {
                failures: window.failures,
                window: config.behavior.global_auth.window,
                action: config.behavior.global_auth.action,
                ban: config.behavior.global_auth.ban,
            });
        }
    }

    /// Record evidence for the cross-request continuity signal. The proxy calls
    /// this for the requests Kunato itself rejects (rule blocks, structural
    /// rejections, the administrative gate, and rate-limit bans); upstream
    /// outcomes arrive through `observe_response`.
    pub fn observe_sequence(
        &self,
        ip: IpAddr,
        config: &Protection,
        kind: SequenceKind,
        path: &str,
        category: Option<&str>,
    ) -> SequenceOutcome {
        self.observe_sequence_with_coupling(ip, config, None, kind, path, category)
    }

    /// Record continuity evidence while checking whether an actively engaged
    /// Tier-2 CORS-immune attacker qualifies for single-window fast-track
    /// escalation (`decoys.coupling.sequence.fast_ban`).
    pub(crate) fn observe_sequence_with_coupling(
        &self,
        ip: IpAddr,
        config: &Protection,
        coupling: Option<&crate::decoy::config::Coupling>,
        kind: SequenceKind,
        path: &str,
        category: Option<&str>,
    ) -> SequenceOutcome {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return SequenceOutcome::default();
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get_mut(&key) else {
            return SequenceOutcome::default();
        };
        let mut decoy_origin_blocks = 0u32;
        let mut fast_track = false;
        let is_origin_attack = matches!(
            kind,
            SequenceKind::RuleBlock | SequenceKind::StructuralReject
        );
        if is_origin_attack
            && let Some(coupling) = coupling
            && coupling.enabled
            && let Some(dc) = entry.decoy_coupling.as_mut()
            && dc.engaged_until > now
            && now.saturating_duration_since(dc.engaged_at) < coupling.engagement_ttl
            && dc.cors_immune
        {
            dc.origin_blocks = dc.origin_blocks.saturating_add(1);
            decoy_origin_blocks = u32::from(dc.origin_blocks);
            if config.behavior.enabled
                && coupling.sequence.enabled
                && coupling.sequence.fast_ban
                && decoy_origin_blocks >= coupling.sequence.fast_ban_blocks
            {
                fast_track = true;
            }
        }
        if !config.behavior.enabled || !config.behavior.sequence.enabled {
            return SequenceOutcome {
                recorded: false,
                flag: None,
                decoy_origin_blocks,
            };
        }
        if entry.banned_until.is_some_and(|until| until > now) {
            // A ban is evidence, but the source's own 429s must neither extend
            // the ban nor be lost. Record it once per ban episode.
            if kind == SequenceKind::RateLimitBan && !entry.sequence.ban_recorded {
                entry.sequence.ban_recorded = true;
                entry.sequence.roll(now, &config.behavior.sequence);
                let normalized = normalize_path(path);
                let canonical = normalized.as_deref().unwrap_or(path);
                entry.sequence.record(kind, canonical, path, category);
                return SequenceOutcome {
                    recorded: true,
                    flag: None,
                    decoy_origin_blocks,
                };
            }
            return SequenceOutcome {
                recorded: false,
                flag: None,
                decoy_origin_blocks,
            };
        }
        entry.sequence.ban_recorded = false;
        let flag = apply_sequence_weighted(
            entry,
            config,
            now,
            kind,
            path,
            category,
            kind.weight(),
            fast_track,
        );
        SequenceOutcome {
            recorded: true,
            flag,
            decoy_origin_blocks,
        }
    }

    /// Observe a WAF rule block for iterative evasion-probing detection
    /// (`protection.behavior.probing`). Repeated identical retries on one rule
    /// count once; distinct blocked payloads across multiple rules (or high
    /// distinct payload counts against one rule) trigger a short escalated ban
    /// even when the source never touched decoys.
    pub fn observe_probing(
        &self,
        ip: IpAddr,
        config: &Protection,
        path: &str,
        rule_key: &str,
        payload_fingerprint: u64,
    ) -> Option<ProbingFlag> {
        let probing = &config.behavior.probing;
        if !config.enabled
            || !config.behavior.enabled
            || !probing.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return None;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let entry = shard.entries.get_mut(&key)?;
        if entry.banned_until.is_some_and(|until| until > now) {
            return None;
        }
        entry.probing.roll(now, probing.window);
        let normalized = normalize_path(path);
        let canonical = normalized.as_deref().unwrap_or(path);
        entry
            .probing
            .record(canonical, rule_key, payload_fingerprint);
        let confirm_ttl = probing
            .window
            .max(probing.ban)
            .max(Duration::from_secs(900))
            .min(config.ban.max_duration.max(Duration::from_secs(900)));
        let was_confirmed = entry.probing.is_confirmed(now);
        if was_confirmed {
            entry.probing.confirmed_origin_blocks =
                entry.probing.confirmed_origin_blocks.saturating_add(1);
            entry.probing.confirmed_until = Some(now + confirm_ttl);
        }
        if entry.probing.flagged {
            return None;
        }
        let distinct_probes = estimate_paths(&entry.probing.distinct_probes);
        let distinct_rules = entry.probing.distinct_rules.count_ones();
        let single_rule_threshold = probing.min_blocks.saturating_mul(2);
        let triggered = (distinct_probes >= probing.min_blocks
            && distinct_rules >= probing.min_rules)
            || distinct_probes >= single_rule_threshold;
        if !triggered {
            return None;
        }
        entry.probing.flagged = true;
        if !was_confirmed {
            entry.probing.mark_confirmed(now, confirm_ttl);
        }
        let mut flag = ProbingFlag {
            blocks: entry.probing.total_blocks,
            distinct_probes,
            distinct_rules,
            action: probing.action,
            ban: None,
        };
        if probing.action == BehaviorAction::Block && config.mode.is_blocking() {
            flag.ban = Some(apply_duration_ban(entry, config, probing.ban, now));
        }
        Some(flag)
    }

    /// Return the count of real-origin WAF blocks accumulated by a source after
    /// being confirmed as an iterative evasion prober (`behavior.probing` or
    /// `behavior.under_fire`). Returns `0` for ordinary sources, allowlisted
    /// sources, or after the confirmation TTL expires.
    pub fn probing_origin_blocks(&self, ip: IpAddr, config: &Protection) -> u32 {
        if !config.enabled
            || !config.behavior.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return 0;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let shard = lock(&self.shards[shard_index(key)]);
        let Some(entry) = shard.entries.get(&key) else {
            return 0;
        };
        entry.probing.confirmed_blocks(now)
    }

    /// Observe a WAF rule block on `path` for the distributed route-scoped
    /// Under-Fire guard (`protection.behavior.under_fire`). Once `min_blocks`
    /// across `min_sources` distinct IPs occur on the same canonical path in
    /// `window`, any offending IP that triggers a `RuleBlock` on that route is
    /// immediately flagged/banned while clean visitors remain untouched.
    pub fn observe_under_fire(
        &self,
        ip: IpAddr,
        config: &Protection,
        path: &str,
    ) -> Option<UnderFireFlag> {
        let under_fire = &config.behavior.under_fire;
        if !config.enabled
            || !config.behavior.enabled
            || !under_fire.enabled
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
        {
            return None;
        }
        let now = Instant::now();
        let key = tracking_key(ip, config);
        let normalized = normalize_path(path);
        let canonical = normalized.as_deref().unwrap_or(path);
        let route_hash = mix64(fnv1a64(canonical));
        let source_hash = ip_hash(key);
        let (route_blocks, distinct_sources, newly_triggered) = {
            let mut table = lock(&self.under_fire);
            table.observe(route_hash, source_hash, under_fire, now)?
        };
        let mut ban = None;
        let confirm_ttl = under_fire
            .window
            .max(under_fire.ban)
            .max(Duration::from_secs(900))
            .min(config.ban.max_duration.max(Duration::from_secs(900)));
        {
            let mut shard = lock(&self.shards[shard_index(key)]);
            if let Some(entry) = shard.entries.get_mut(&key) {
                if !entry.probing.is_confirmed(now) {
                    entry.probing.mark_confirmed(now, confirm_ttl);
                } else if !config.behavior.probing.enabled {
                    entry.probing.confirmed_origin_blocks =
                        entry.probing.confirmed_origin_blocks.saturating_add(1);
                    entry.probing.confirmed_until = Some(now + confirm_ttl);
                } else {
                    entry.probing.confirmed_until = Some(match entry.probing.confirmed_until {
                        Some(existing) if existing > now + confirm_ttl => existing,
                        _ => now + confirm_ttl,
                    });
                }
                if under_fire.action == BehaviorAction::Block
                    && config.mode.is_blocking()
                    && entry.banned_until.is_none_or(|until| until <= now)
                {
                    ban = Some(apply_duration_ban(entry, config, under_fire.ban, now));
                }
            }
        }
        Some(UnderFireFlag {
            route_blocks,
            distinct_sources,
            newly_triggered,
            action: under_fire.action,
            ban,
        })
    }

    /// Returns the remaining global authentication block for a request on an
    /// authentication path. The block is set when the global failure window
    /// crosses its threshold and the configured action is BLOCK.
    pub fn global_auth_block(
        &self,
        ip: IpAddr,
        path: &str,
        config: &Protection,
    ) -> Option<Duration> {
        if !config.enabled
            || !config.behavior.enabled
            || !config.behavior.global_auth.enabled
            || config.behavior.global_auth.action != BehaviorAction::Block
            || !config.mode.is_blocking()
            || is_allowlisted(normalize_ip(ip), &config.allowlist)
            || !auth_path_matches(&config.behavior.auth.paths, path)
        {
            return None;
        }
        let now = Instant::now();
        let remaining = {
            let mut window = lock(&self.global_auth);
            let until = window.blocked_until?;
            if until > now {
                until.saturating_duration_since(now)
            } else {
                window.blocked_until = None;
                return None;
            }
        };
        // A distributed authentication attack must not lock every user out. A
        // source is only covered by the global block after it has contributed
        // a recent authentication failure itself; a clean client keeps using
        // the login endpoint.
        let key = tracking_key(ip, config);
        let mut shard = lock(&self.shards[shard_index(key)]);
        let entry = shard.entries.get_mut(&key)?;
        entry.behavior.roll(now, config.behavior.window);
        (entry.behavior.global_auth_failures > 0).then_some(remaining)
    }

    pub fn try_acquire_connection(
        self: &Arc<Self>,
        ip: IpAddr,
        config: &Protection,
    ) -> Option<ConnectionGuard> {
        self.try_acquire_connection_for_peer(ip, config, false)
    }

    /// Acquire a connection slot for a transport peer. When `trusted_proxy` is
    /// true (the peer matches `client_ip.trusted_proxies`), the peer multiplexes
    /// downstream clients and is exempt from the per-IP connection cap while
    /// still bounded by the global `max_connections` cap.
    pub fn try_acquire_connection_for_peer(
        self: &Arc<Self>,
        ip: IpAddr,
        config: &Protection,
        trusted_proxy: bool,
    ) -> Option<ConnectionGuard> {
        let key = tracking_key(ip, config);

        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return Some(self.connection_guard(key, false, false));
        }

        if self
            .global_connections
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |count| {
                (count < config.max_connections).then(|| count + 1)
            })
            .is_err()
        {
            return None;
        }

        if trusted_proxy {
            return Some(self.connection_guard(key, false, true));
        }

        let now = Instant::now();
        let Some(mut shard) = self.client_shard(key, config, now) else {
            self.global_connections.fetch_sub(1, Ordering::AcqRel);
            return None;
        };

        let Some(entry) = shard.entries.get_mut(&key) else {
            self.global_connections.fetch_sub(1, Ordering::AcqRel);
            return None;
        };

        if entry.connections >= config.max_connections_per_ip {
            self.global_connections.fetch_sub(1, Ordering::AcqRel);
            return None;
        }

        entry.connections += 1;
        entry.last_seen = now;
        drop(shard);

        Some(self.connection_guard(key, true, true))
    }

    fn connection_guard(
        self: &Arc<Self>,
        key: IpAddr,
        per_ip: bool,
        counted: bool,
    ) -> ConnectionGuard {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        ConnectionGuard {
            state: Arc::clone(self),
            key,
            per_ip,
            counted,
        }
    }

    fn client_shard(
        &self,
        key: IpAddr,
        config: &Protection,
        now: Instant,
    ) -> Option<MutexGuard<'_, Shard>> {
        let mut shard = lock(&self.shards[shard_index(key)]);
        if shard.entries.contains_key(&key) {
            return Some(shard);
        }
        if !reserve_slot(&self.tracked_ips, config.max_tracked_ips) {
            drop(shard);
            self.sweep_stale(now);
            shard = lock(&self.shards[shard_index(key)]);
            if shard.entries.contains_key(&key) {
                return Some(shard);
            }
            if !reserve_slot(&self.tracked_ips, config.max_tracked_ips) {
                // The table is full of recently active sources. Evict the
                // least recently seen idle entry in this shard so a new client
                // is still tracked; active connections and live bans stay.
                if !evict_oldest(&mut shard.entries, now) {
                    // This shard is all active or banned, but another shard may
                    // hold an idle entry: one shard must not be able to deny
                    // tracking to every other.
                    drop(shard);
                    if !self.evict_oldest_any_shard(now) {
                        return None;
                    }
                    shard = lock(&self.shards[shard_index(key)]);
                    if shard.entries.contains_key(&key) {
                        return Some(shard);
                    }
                    if !reserve_slot(&self.tracked_ips, config.max_tracked_ips) {
                        return None;
                    }
                }
                shard.entries.insert(key, Entry::new(now, config.burst));
                return Some(shard);
            }
        }
        shard.entries.insert(key, Entry::new(now, config.burst));
        Some(shard)
    }

    /// Drop entries that are stale in every shard, at most once per
    /// [`SWEEP_INTERVAL`].
    fn sweep_stale(&self, now: Instant) {
        {
            let mut last_sweep = lock(&self.last_sweep);
            if last_sweep.is_some_and(|last| now.saturating_duration_since(last) < SWEEP_INTERVAL) {
                return;
            }
            *last_sweep = Some(now);
        }
        for shard in &self.shards {
            let mut shard = lock(shard);
            let before = shard.entries.len();
            evict_stale(&mut shard.entries, now);
            self.tracked_ips
                .fetch_sub(before - shard.entries.len(), Ordering::AcqRel);
        }
    }

    /// Remove the least recently seen idle entry from any shard and free its
    /// slot. Used when the target shard has nothing to evict.
    fn evict_oldest_any_shard(&self, now: Instant) -> bool {
        {
            let failed = lock(&self.last_failed_evict);
            if failed.is_some_and(|last| now.saturating_duration_since(last) < GLOBAL_WINDOW) {
                return false;
            }
        }
        let mut oldest: Option<(u8, Instant, usize, IpAddr)> = None;
        for (index, shard) in self.shards.iter().enumerate() {
            let shard = lock(shard);
            let Some((&key, entry)) = shard
                .entries
                .iter()
                .filter(|(_, entry)| {
                    entry.connections == 0 && !entry.banned_until.is_some_and(|until| until > now)
                })
                .take(EVICT_SCAN_LIMIT)
                .min_by_key(|(_, entry)| (entry_security_rank(entry, now), entry.last_seen))
            else {
                continue;
            };
            if oldest.is_none_or(|(rank, seen, _, _)| {
                (entry_security_rank(entry, now), entry.last_seen) < (rank, seen)
            }) {
                oldest = Some((entry_security_rank(entry, now), entry.last_seen, index, key));
            }
        }
        let Some((_, _, index, candidate)) = oldest else {
            *lock(&self.last_failed_evict) = Some(now);
            return false;
        };
        let mut shard = lock(&self.shards[index]);
        let evicted = if shard.entries.get(&candidate).is_some_and(|entry| {
            entry.connections == 0 && !entry.banned_until.is_some_and(|until| until > now)
        }) {
            shard.entries.remove(&candidate).is_some()
        } else {
            evict_oldest(&mut shard.entries, now)
        };
        if !evicted {
            return false;
        }
        self.tracked_ips.fetch_sub(1, Ordering::AcqRel);
        true
    }

    fn sweep_stale_rules(&self, now: Instant) {
        {
            let mut last_sweep = lock(&self.last_rule_sweep);
            if last_sweep.is_some_and(|last| now.saturating_duration_since(last) < SWEEP_INTERVAL) {
                return;
            }
            *last_sweep = Some(now);
        }
        for shard in &self.rule_shards {
            let mut shard = lock(shard);
            let before = shard.entries.len();
            shard.entries.retain(|_, bucket| {
                now.saturating_duration_since(bucket.last_seen) < bucket.retention
            });
            self.tracked_rules
                .fetch_sub(before - shard.entries.len(), Ordering::AcqRel);
        }
    }

    /// Remove the least recently seen rule bucket from any shard. The scan is
    /// expensive, so a table that is full of recently active sources only pays
    /// for it once per [`GLOBAL_WINDOW`].
    fn evict_rule_oldest_any_shard(&self, now: Instant) -> bool {
        {
            let failed = lock(&self.last_rule_failed_evict);
            if failed.is_some_and(|last| now.saturating_duration_since(last) < GLOBAL_WINDOW) {
                return false;
            }
        }
        let mut oldest: Option<(Instant, usize, (RuleLimitKey, IpAddr))> = None;
        for (index, shard) in self.rule_shards.iter().enumerate() {
            let shard = lock(shard);
            let Some((key, bucket)) = shard
                .entries
                .iter()
                .min_by_key(|(_, bucket)| bucket.last_seen)
            else {
                continue;
            };
            if oldest
                .as_ref()
                .is_none_or(|(seen, _, _)| bucket.last_seen < *seen)
            {
                oldest = Some((bucket.last_seen, index, key.clone()));
            }
        }
        let Some((_, index, candidate)) = oldest else {
            *lock(&self.last_rule_failed_evict) = Some(now);
            return false;
        };
        let mut shard = lock(&self.rule_shards[index]);
        if shard.entries.remove(&candidate).is_none() {
            return false;
        }
        self.tracked_rules.fetch_sub(1, Ordering::AcqRel);
        true
    }

    fn check_client(&self, key: IpAddr, config: &Protection, cost: f64) -> Option<Decision> {
        let now = Instant::now();
        let Some(mut shard) = self.client_shard(key, config, now) else {
            return Some(Decision::Overloaded {
                retry_after: GLOBAL_WINDOW,
            });
        };

        let entry = shard.entries.get_mut(&key)?;
        entry.last_seen = now;

        if let Some(mut until) = entry.banned_until {
            if now < until {
                if !config.ban.probe_extension.is_zero() {
                    let last_mark = entry.ban_last_extended.or(entry.ban_started).unwrap_or(now);
                    if now.saturating_duration_since(last_mark) >= BAN_PROBE_EXTEND_COOLDOWN {
                        let cap = entry.ban_started.unwrap_or(now) + config.ban.max_duration;
                        let extended = (until + config.ban.probe_extension).min(cap);
                        if extended > until {
                            until = extended;
                            entry.banned_until = Some(until);
                            entry.ban_last_extended = Some(now);
                        }
                    }
                }
                return Some(Decision::Banned {
                    retry_after: until.saturating_duration_since(now),
                });
            }
            entry.banned_until = None;
            entry.ban_started = None;
            entry.ban_last_extended = None;
            entry.violations = 0;
            entry.window_start = now;
            entry.throttle = ThrottleLog::default();
        }

        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * config.requests_per_second).min(config.burst);
            entry.last_refill = now;
        }

        if entry.tokens >= cost {
            entry.tokens -= cost;
            return None;
        }

        if now.saturating_duration_since(entry.window_start) > config.ban.window {
            entry.window_start = now;
            entry.violations = 0;
        }
        entry.violations = entry.violations.saturating_add(1);

        if entry.violations >= config.ban.violations {
            entry.violations = 0;
            entry.window_start = now;
            entry.ban_count = entry.ban_count.saturating_add(1);
            let duration = escalated_duration(
                config.ban.duration,
                config.ban.max_duration,
                entry.ban_count,
            );
            set_ban_window(entry, now, duration);
            entry.behavior.reset(now);
            entry.sequence.reset(now);
            entry.probing.reset(now);
            return Some(Decision::Banned {
                retry_after: duration,
            });
        }

        let deficit = (cost - entry.tokens).max(0.001);
        let retry_after = Duration::try_from_secs_f64(deficit / config.requests_per_second)
            .unwrap_or(Duration::MAX);
        Some(Decision::RateLimited { retry_after })
    }

    fn check_global(&self, config: &Protection, cost: f64) -> Decision {
        let now = Instant::now();
        let mut window = lock(&self.global_requests);

        if now.saturating_duration_since(window.started) >= GLOBAL_WINDOW {
            window.started = now;
            window.count = 0.0;
        }
        window.count += cost;

        if window.count > config.global_requests_per_second {
            return Decision::Overloaded {
                retry_after: GLOBAL_WINDOW,
            };
        }

        Decision::Allow
    }

    /// Returns `true` while `ip` stays within the rule's budget of
    /// `limit.requests` per `limit.window` (burst up to `requests`).
    pub fn check_rule_limit(
        &self,
        key: &RuleLimitKey,
        ip: IpAddr,
        limit: &RuleLimit,
        config: &Protection,
    ) -> bool {
        if !config.enabled || is_allowlisted(normalize_ip(ip), &config.allowlist) {
            return true;
        }

        let now = Instant::now();
        let tracking = tracking_key(ip, config);
        let map_key = (Arc::clone(key), tracking);
        let mut shard = lock(&self.rule_shards[shard_index(tracking)]);

        if !shard.entries.contains_key(&map_key) {
            if !reserve_slot(&self.tracked_rules, config.max_tracked_ips) {
                drop(shard);
                self.sweep_stale_rules(now);
                shard = lock(&self.rule_shards[shard_index(tracking)]);
                if !shard.entries.contains_key(&map_key) {
                    if !reserve_slot(&self.tracked_rules, config.max_tracked_ips) {
                        // A full table must not lock every new source out of
                        // rule-level limits. Reclaim the least recently seen
                        // bucket before failing closed.
                        drop(shard);
                        let evicted = self.evict_rule_oldest_any_shard(now);
                        shard = lock(&self.rule_shards[shard_index(tracking)]);
                        if !evicted && evict_rule_oldest(&mut shard.entries) {
                            self.tracked_rules.fetch_sub(1, Ordering::AcqRel);
                        }
                        if !reserve_slot(&self.tracked_rules, config.max_tracked_ips) {
                            return false;
                        }
                    }
                    let burst = f64::from(limit.requests);
                    shard
                        .entries
                        .insert(map_key.clone(), RuleBucket::new(now, burst, limit.window));
                }
            } else {
                let burst = f64::from(limit.requests);
                shard
                    .entries
                    .insert(map_key.clone(), RuleBucket::new(now, burst, limit.window));
            }
        }

        let Some(bucket) = shard.entries.get_mut(&map_key) else {
            return false;
        };
        bucket.last_seen = now;
        bucket.retention = limit.window.max(STALE_AFTER);

        let burst = f64::from(limit.requests);
        let rate = burst / limit.window.as_secs_f64().max(0.001);
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
            bucket.last_refill = now;
        }

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Rule-conditioned rate limiting as seen by the evaluation engine: a rule
/// stays transparent while its source is within budget and fires beyond it.
pub trait RuleLimitCheck {
    /// Returns `true` while `ip` stays within the rule's budget.
    fn permit(
        &self,
        key: &RuleLimitKey,
        ip: IpAddr,
        limit: &RuleLimit,
        protection: &Protection,
    ) -> bool;
}

impl RuleLimitCheck for ProtectionState {
    fn permit(
        &self,
        key: &RuleLimitKey,
        ip: IpAddr,
        limit: &RuleLimit,
        protection: &Protection,
    ) -> bool {
        self.check_rule_limit(key, ip, limit, protection)
    }
}

impl Default for ProtectionState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ConnectionGuard {
    state: Arc<ProtectionState>,
    key: IpAddr,
    per_ip: bool,
    counted: bool,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
        if self.counted {
            self.state.global_connections.fetch_sub(1, Ordering::AcqRel);
        }
        if self.per_ip {
            let mut shard = lock(&self.state.shards[shard_index(self.key)]);
            if let Some(entry) = shard.entries.get_mut(&self.key) {
                entry.connections = entry.connections.saturating_sub(1);
            }
        }
    }
}

#[derive(Default)]
struct Shard {
    entries: HashMap<IpAddr, Entry>,
}

#[derive(Default)]
struct RuleShard {
    entries: HashMap<(RuleLimitKey, IpAddr), RuleBucket>,
}

struct RuleBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
    retention: Duration,
}

impl RuleBucket {
    fn new(now: Instant, burst: f64, window: Duration) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            last_seen: now,
            retention: window.max(STALE_AFTER),
        }
    }
}

const MAX_RECENT_SESSIONS_PER_IP: usize = 4;

#[derive(Clone, Copy)]
struct RecentSession {
    key: [u8; 16],
    identity: [u8; 16],
    seen_at: Instant,
}

struct Entry {
    decoy_quota: Option<crate::decoy::Bucket>,
    decoy_log: Option<Instant>,
    decoy_coupling: Option<DecoyCouplingEntry>,
    tokens: f64,
    last_refill: Instant,
    violations: u32,
    window_start: Instant,
    banned_until: Option<Instant>,
    ban_started: Option<Instant>,
    ban_last_extended: Option<Instant>,
    ban_count: u32,
    connections: u32,
    last_seen: Instant,
    behavior: BehaviorEntry,
    sequence: SequenceEntry,
    probing: ProbingEntry,
    throttle: ThrottleLog,
    recent_sessions: Vec<RecentSession>,
}

struct DecoyCouplingEntry {
    engaged_at: Instant,
    engaged_until: Instant,
    cors_immune: bool,
    gravity_tokens: f64,
    gravity_last_refill: Instant,
    gravity_log_at: Option<Instant>,
    gravity_log_suppressed: u32,
    tarpit_grace_used: u8,
    tarpit_active: Arc<AtomicU8>,
    sequence_window_start: Option<Instant>,
    last_admin_lock_log: Option<Instant>,
    origin_blocks: u16,
}

impl Entry {
    fn new(now: Instant, burst: f64) -> Self {
        Self {
            decoy_quota: None,
            decoy_log: None,
            decoy_coupling: None,
            tokens: burst,
            last_refill: now,
            violations: 0,
            window_start: now,
            banned_until: None,
            ban_started: None,
            ban_last_extended: None,
            ban_count: 0,
            connections: 0,
            last_seen: now,
            behavior: BehaviorEntry::new(now),
            sequence: SequenceEntry::new(now),
            probing: ProbingEntry::new(now),
            throttle: ThrottleLog::default(),
            recent_sessions: Vec::new(),
        }
    }
}

struct ProbingEntry {
    window_start: Instant,
    total_blocks: u32,
    distinct_probes: [u64; 4],
    distinct_rules: u64,
    flagged: bool,
    confirmed_until: Option<Instant>,
    confirmed_origin_blocks: u32,
}

impl ProbingEntry {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            total_blocks: 0,
            distinct_probes: [0; 4],
            distinct_rules: 0,
            flagged: false,
            confirmed_until: None,
            confirmed_origin_blocks: 0,
        }
    }

    fn reset(&mut self, now: Instant) {
        let confirmed_until = self.confirmed_until.filter(|until| *until > now);
        let confirmed_origin_blocks = if confirmed_until.is_some() {
            self.confirmed_origin_blocks
        } else {
            0
        };
        *self = Self {
            confirmed_until,
            confirmed_origin_blocks,
            ..Self::new(now)
        };
    }

    fn roll(&mut self, now: Instant, window: Duration) {
        if self.confirmed_until.is_some_and(|until| until <= now) {
            self.confirmed_until = None;
            self.confirmed_origin_blocks = 0;
        }
        if now.saturating_duration_since(self.window_start) >= window {
            self.reset(now);
        }
    }

    fn is_confirmed(&self, now: Instant) -> bool {
        self.confirmed_until.is_some_and(|until| until > now)
    }

    fn mark_confirmed(&mut self, now: Instant, ttl: Duration) {
        let next = now + ttl;
        self.confirmed_until = Some(match self.confirmed_until {
            Some(existing) if existing > next => existing,
            _ => next,
        });
        if self.confirmed_origin_blocks == 0 {
            self.confirmed_origin_blocks = 1;
        } else {
            self.confirmed_origin_blocks = self.confirmed_origin_blocks.saturating_add(1);
        }
    }

    fn confirmed_blocks(&self, now: Instant) -> u32 {
        if self.is_confirmed(now) {
            self.confirmed_origin_blocks
        } else {
            0
        }
    }

    fn record(&mut self, canonical_path: &str, rule_key: &str, payload_fingerprint: u64) {
        self.total_blocks = self.total_blocks.saturating_add(1);
        let mut probe_hash = fnv1a64(canonical_path);
        probe_hash ^= fnv1a64(rule_key).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        probe_hash ^= payload_fingerprint.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        insert_bloom(&mut self.distinct_probes, mix64(probe_hash));
        let rule_bit = (mix64(fnv1a64(rule_key)) % 64) as u32;
        self.distinct_rules |= 1u64 << rule_bit;
    }
}

#[derive(Default)]
struct UnderFireTable {
    routes: HashMap<u64, UnderFireRoute>,
}

struct UnderFireRoute {
    window_start: Instant,
    total_blocks: u32,
    sources: [u64; 4],
    active_until: Option<Instant>,
    logged: bool,
    last_seen: Instant,
}

impl UnderFireTable {
    fn observe(
        &mut self,
        route_hash: u64,
        source_hash: u64,
        config: &crate::config::UnderFireConfig,
        now: Instant,
    ) -> Option<(u32, u32, bool)> {
        if !self.routes.contains_key(&route_hash) && self.routes.len() >= MAX_UNDER_FIRE_ROUTES {
            self.routes.retain(|_, route| {
                route.active_until.is_some_and(|until| until > now)
                    || now.saturating_duration_since(route.window_start) < config.window
            });
            if self.routes.len() >= MAX_UNDER_FIRE_ROUTES {
                let oldest = self
                    .routes
                    .iter()
                    .min_by_key(|(_, route)| route.last_seen)
                    .map(|(k, _)| *k);
                if let Some(key) = oldest {
                    self.routes.remove(&key);
                }
            }
        }
        let route = self
            .routes
            .entry(route_hash)
            .or_insert_with(|| UnderFireRoute {
                window_start: now,
                total_blocks: 0,
                sources: [0; 4],
                active_until: None,
                logged: false,
                last_seen: now,
            });
        route.last_seen = now;
        if route.active_until.is_some_and(|until| until <= now) {
            route.active_until = None;
        }
        if now.saturating_duration_since(route.window_start) >= config.window {
            route.window_start = now;
            route.total_blocks = 0;
            route.sources = [0; 4];
            route.logged = false;
        }
        route.total_blocks = route.total_blocks.saturating_add(1);
        insert_bloom(&mut route.sources, source_hash);
        let distinct_sources = estimate_paths(&route.sources);
        let already_active = route.active_until.is_some_and(|until| until > now);
        let threshold_met =
            route.total_blocks >= config.min_blocks && distinct_sources >= config.min_sources;
        if !already_active && !threshold_met {
            return None;
        }
        let newly_triggered = !route.logged && threshold_met;
        if threshold_met {
            route.logged = true;
            route.active_until = Some(now + config.ban);
        }
        Some((route.total_blocks, distinct_sources, newly_triggered))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThrottleKind {
    RateLimited,
    Ban,
}

#[derive(Default)]
struct ThrottleLog {
    last_at: Option<Instant>,
    suppressed: u32,
    last_was_ban: bool,
}

struct BehaviorEntry {
    window_start: Instant,
    requests: u32,
    not_found: u32,
    auth_failures: u32,
    global_auth_failures: u32,
    not_found_paths: [u64; 4],
    non_404_paths: [u64; 4],
    content: u32,
    content_paths: [u64; 4],
    flags: u8,
}

impl BehaviorEntry {
    const ENUMERATION_FLAG: u8 = 1;
    const AUTH_FLAG: u8 = 2;
    const SCRAPING_FLAG: u8 = 4;

    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            requests: 0,
            not_found: 0,
            auth_failures: 0,
            global_auth_failures: 0,
            not_found_paths: [0; 4],
            non_404_paths: [0; 4],
            content: 0,
            content_paths: [0; 4],
            flags: 0,
        }
    }

    fn reset(&mut self, now: Instant) {
        *self = Self::new(now);
    }

    fn roll(&mut self, now: Instant, window: Duration) {
        if now.saturating_duration_since(self.window_start) >= window {
            self.reset(now);
        }
    }

    fn add_path(&mut self, path: &str) {
        add_hashed_path(&mut self.not_found_paths, path);
    }

    fn distinct_paths(&self) -> u32 {
        estimate_paths(&self.not_found_paths)
    }

    fn add_non_404_path(&mut self, path: &str) {
        add_hashed_path(&mut self.non_404_paths, path);
    }

    fn distinct_non_404_paths(&self) -> u32 {
        estimate_paths(&self.non_404_paths)
    }

    fn add_content_path(&mut self, path: &str) {
        add_hashed_path(&mut self.content_paths, path);
    }

    fn distinct_content_paths(&self) -> u32 {
        estimate_paths(&self.content_paths)
    }
}

fn add_hashed_path(paths: &mut [u64; 4], path: &str) {
    let hash = mix64(fnv1a64(path));
    insert_bloom(paths, hash);
}

/// Fixed-size cross-request evidence for one source. The short window resets
/// on activity-driven rollover and only feeds the log line; `min_windows`
/// forces the source to come back in a later window before the action fires,
/// so a single burst cannot ban through this signal.
struct SequenceEntry {
    score_short: f64,
    score_long: f64,
    last_update: Instant,
    short_start: Instant,
    long_start: Instant,
    canonical: [u64; 4],
    raw: [u64; 4],
    kinds: u16,
    windows: u32,
    events: u32,
    categories: u16,
    flagged: bool,
    ban_recorded: bool,
}

impl SequenceEntry {
    fn new(now: Instant) -> Self {
        Self {
            score_short: 0.0,
            score_long: 0.0,
            last_update: now,
            short_start: now,
            long_start: now,
            canonical: [0; 4],
            raw: [0; 4],
            kinds: 0,
            windows: 0,
            events: 0,
            categories: 0,
            flagged: false,
            ban_recorded: false,
        }
    }

    fn reset(&mut self, now: Instant) {
        *self = Self::new(now);
    }

    fn roll(&mut self, now: Instant, config: &SequenceConfig) {
        if now.saturating_duration_since(self.long_start) >= config.long_window {
            self.reset(now);
            return;
        }
        if now.saturating_duration_since(self.short_start) >= config.short_window {
            if self.events > 0 {
                self.windows = self.windows.saturating_add(1).min(MAX_SEQUENCE_WINDOWS);
            }
            self.score_short = 0.0;
            self.short_start = now;
        }
        let elapsed = now
            .saturating_duration_since(self.last_update)
            .as_secs_f64();
        if elapsed > 0.0 {
            let factor = 0.5f64.powf(elapsed / config.half_life.as_secs_f64());
            self.score_long *= factor;
            self.score_short *= factor;
        }
        self.last_update = now;
    }

    fn record(&mut self, kind: SequenceKind, canonical: &str, raw: &str, category: Option<&str>) {
        self.record_weighted(kind, canonical, raw, category, kind.weight());
    }

    fn record_weighted(
        &mut self,
        kind: SequenceKind,
        canonical: &str,
        raw: &str,
        category: Option<&str>,
        base_weight: f64,
    ) {
        if self.events == 0 {
            self.windows = 1;
        }
        self.events = self.events.saturating_add(1);
        self.kinds |= kind.bit();

        let canonical_hash = mix64(fnv1a64(canonical));
        let raw_hash = mix64(fnv1a64(raw));
        let mut weight = base_weight;
        if contains_bloom(&self.canonical, canonical_hash) && !contains_bloom(&self.raw, raw_hash) {
            weight += SEQUENCE_VARIANT_WEIGHT;
        }
        insert_bloom(&mut self.canonical, canonical_hash);
        insert_bloom(&mut self.raw, raw_hash);

        if let Some(category) = category {
            let bit = (mix64(fnv1a64(category)) % 16) as u16;
            self.categories |= 1u16 << bit;
            if self.categories.count_ones() == 2 {
                weight += SEQUENCE_CATEGORY_WEIGHT;
            }
        }

        self.score_short += weight;
        self.score_long += weight;
    }

    fn triggered_with_fast_track(&self, config: &SequenceConfig, fast_track: bool) -> bool {
        self.score_long >= config.threshold
            && self.kinds.count_ones() >= config.min_dimensions
            && (fast_track || self.windows >= config.min_windows)
    }
}

fn apply_sequence(
    entry: &mut Entry,
    config: &Protection,
    now: Instant,
    kind: SequenceKind,
    path: &str,
    category: Option<&str>,
) -> Option<SequenceFlag> {
    apply_sequence_weighted(
        entry,
        config,
        now,
        kind,
        path,
        category,
        kind.weight(),
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_sequence_weighted(
    entry: &mut Entry,
    config: &Protection,
    now: Instant,
    kind: SequenceKind,
    path: &str,
    category: Option<&str>,
    weight: f64,
    fast_track: bool,
) -> Option<SequenceFlag> {
    let sequence = &config.behavior.sequence;
    entry.sequence.roll(now, sequence);
    let normalized = normalize_path(path);
    let canonical = normalized.as_deref().unwrap_or(path);
    entry
        .sequence
        .record_weighted(kind, canonical, path, category, weight);

    if entry.sequence.flagged
        || !entry
            .sequence
            .triggered_with_fast_track(sequence, fast_track)
    {
        return None;
    }
    let used_fast_track = fast_track && entry.sequence.windows < sequence.min_windows;
    entry.sequence.flagged = true;
    let mut flag = SequenceFlag {
        score: entry.sequence.score_long,
        score_short: entry.sequence.score_short,
        kinds: entry.sequence.kinds,
        windows: entry.sequence.windows,
        action: sequence.action,
        ban: None,
        fast_track: used_fast_track,
    };
    if sequence.action == BehaviorAction::Block && config.mode.is_blocking() {
        flag.ban = Some(apply_sequence_ban(entry, config, now));
    }
    Some(flag)
}

fn set_ban_window(entry: &mut Entry, now: Instant, duration: Duration) {
    entry.banned_until = Some(now + duration);
    entry.ban_started = Some(now);
    entry.ban_last_extended = None;
}

fn apply_sequence_ban(entry: &mut Entry, config: &Protection, now: Instant) -> Duration {
    let duration = apply_duration_ban(entry, config, config.behavior.sequence.ban, now);
    entry.sequence.ban_recorded = true;
    duration
}

fn apply_duration_ban(
    entry: &mut Entry,
    config: &Protection,
    base: Duration,
    now: Instant,
) -> Duration {
    entry.violations = 0;
    entry.window_start = now;
    entry.ban_count = entry.ban_count.saturating_add(1);
    let duration = escalated_duration(base, config.ban.max_duration, entry.ban_count);
    set_ban_window(entry, now, duration);
    entry.behavior.reset(now);
    entry.sequence.reset(now);
    entry.probing.reset(now);
    if let Some(dc) = entry.decoy_coupling.as_mut() {
        dc.origin_blocks = 0;
    }
    duration
}

fn insert_bloom(bits: &mut [u64; 4], hash: u64) {
    let first = (hash & 0xff) as usize;
    let second = ((hash >> 32) & 0xff) as usize;
    bits[first / 64] |= 1u64 << (first % 64);
    bits[second / 64] |= 1u64 << (second % 64);
}

fn contains_bloom(bits: &[u64; 4], hash: u64) -> bool {
    let first = (hash & 0xff) as usize;
    let second = ((hash >> 32) & 0xff) as usize;
    bits[first / 64] & (1u64 << (first % 64)) != 0
        && bits[second / 64] & (1u64 << (second % 64)) != 0
}

fn estimate_paths(paths: &[u64; 4]) -> u32 {
    let set_bits: u32 = paths.iter().map(|word| word.count_ones()).sum();
    if set_bits >= 256 {
        return 256;
    }
    let ratio = f64::from(set_bits) / 256.0;
    let estimate = -128.0 * (1.0 - ratio).ln();
    estimate.round().clamp(0.0, 256.0) as u32
}

struct GlobalAuthWindow {
    started: Instant,
    failures: u32,
    logged: bool,
    blocked_until: Option<Instant>,
}

struct GlobalWindow {
    started: Instant,
    count: f64,
}

fn enumeration_flagged(entry: &Entry, behavior: &BehaviorConfig) -> bool {
    let distinct_404 = entry.behavior.distinct_paths();
    if entry.behavior.requests < behavior.min_requests
        || distinct_404 < behavior.enumeration.distinct_paths
    {
        return false;
    }
    let raw_ratio = f64::from(entry.behavior.not_found) / f64::from(entry.behavior.requests);
    // Comparing distinct 404 paths against distinct non-404 paths prevents
    // repeating a single benign 200 URL from diluting the 404 ratio while still
    // protecting normal multi-page browsing and busy NATs.
    let distinct_total = distinct_404.saturating_add(entry.behavior.distinct_non_404_paths());
    let distinct_ratio = if distinct_total == 0 {
        0.0
    } else {
        f64::from(distinct_404) / f64::from(distinct_total)
    };
    raw_ratio.max(distinct_ratio) >= behavior.enumeration.not_found_ratio
}

fn apply_behavior_ban(entry: &mut Entry, config: &Protection, now: Instant) -> Duration {
    entry.violations = 0;
    entry.window_start = now;
    entry.ban_count = entry.ban_count.saturating_add(1);
    let duration = escalated_duration(
        config.ban.duration,
        config.ban.max_duration,
        entry.ban_count,
    );
    set_ban_window(entry, now, duration);
    entry.probing.reset(now);
    duration
}

fn ip_hash(ip: IpAddr) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    match ip {
        IpAddr::V4(v4) => {
            for byte in v4.octets() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for byte in v6.octets() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }
    mix64(hash)
}

/// Compute a fast, bounded 64-bit fingerprint of a blocked request payload so
/// iterative WAF evasion probes can be distinguished from identical retries
/// without retaining raw request data.
pub(crate) fn probe_fingerprint(
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &http::HeaderMap,
    body_prefix: &[u8],
) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut mix_slice = |slice: &[u8]| {
        for &byte in slice {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for slice in [
        method.as_str().as_bytes(),
        b"\0",
        path.as_bytes(),
        b"\0",
        query.unwrap_or_default().as_bytes(),
        b"\0",
        &body_prefix[..body_prefix.len().min(4096)],
    ] {
        mix_slice(slice);
    }
    // Include bounded prefixes of attack-bearing headers so iterative header
    // and cookie probing (such as JWT algorithm-confusion variants on the same
    // GET endpoint) registers distinct probe fingerprints.
    for name in [
        "authorization",
        "cookie",
        "x-api-key",
        "x-access-token",
        "referer",
        "user-agent",
    ] {
        for value in headers.get_all(name) {
            let bytes = value.as_bytes();
            mix_slice(b"\0");
            mix_slice(name.as_bytes());
            mix_slice(b":");
            mix_slice(&bytes[..bytes.len().min(1024)]);
        }
    }
    mix64(hash)
}

fn fnv1a64(value: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// SplitMix64 finalizer: FNV-1a has weak diffusion in the low bits for short
/// strings, which would make the two Bloom-filter bit positions correlate.
fn mix64(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    value ^= value >> 33;
    value
}

fn auth_path_matches(paths: &RegexSet, path: &str) -> bool {
    path_forms_match(path, |candidate| paths.is_match(candidate))
}

fn auth_success_path_matches(pattern: &Regex, path: &str) -> bool {
    path_forms_match(path, |candidate| pattern.is_match(candidate))
}

/// Try every decoded and normalized form of the path that a container might
/// route to the same handler.
fn path_forms_match(path: &str, matches: impl Fn(&str) -> bool) -> bool {
    for form in percent_decode_forms(path) {
        let normalized = normalize_path(form.as_ref());
        let candidate = normalized.as_deref().unwrap_or(form.as_ref());
        if matches(candidate) {
            return true;
        }
        // Servlet containers accept matrix parameters (`/login;jsessionid=...`)
        // and route them to the same handler, so the login regexes must see
        // the path without them.
        let stripped = without_matrix_params(candidate);
        if matches(&stripped) {
            return true;
        }
        if let Some(normalized_stripped) = normalize_path(&stripped)
            && matches(&normalized_stripped)
        {
            return true;
        }
    }
    false
}

fn without_matrix_params(path: &str) -> String {
    path.split('/')
        .map(|segment| segment.split(';').next().unwrap_or(segment))
        .collect::<Vec<_>>()
        .join("/")
}

fn is_static_asset(path: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/static/",
        "/assets/",
        "/build/",
        "/dist/",
        "/_next/static/",
        "/_nuxt/",
        "/_ipx/",
        "/_app/",
        "/_astro/",
        "/_build/",
        "/images/",
        "/img/",
        "/fonts/",
        "/media/",
    ];
    const EXACT: &[&str] = &[
        "/favicon.ico",
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap.xml.gz",
        "/manifest.json",
        "/site.webmanifest",
        "/manifest.webmanifest",
        "/_next/image",
    ];
    const EXTENSIONS: &[&str] = &[
        "css",
        "js",
        "mjs",
        "map",
        "wasm",
        "webmanifest",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "avif",
        "svg",
        "ico",
        "woff",
        "woff2",
        "ttf",
        "otf",
        "eot",
        "mp4",
        "webm",
        "mp3",
        "wav",
        "ogg",
        "flac",
        "m4a",
    ];

    if PREFIXES.iter().any(|prefix| path.starts_with(prefix)) {
        return true;
    }
    if EXACT
        .iter()
        .any(|candidate| path.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    let basename = path.rsplit('/').next().unwrap_or(path);
    let Some((_, extension)) = basename.rsplit_once('.') else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    EXTENSIONS.contains(&extension.as_str())
}

/// True when a `GET`/`HEAD` request is a browser or meta-framework viewport
/// prefetch (Next.js `<Link>` prefetch, browser `Sec-Purpose: prefetch`, or
/// static-prop data endpoints `/_next/data/*`, `/*/__data.json`,
/// `/*/_payload.json`). Exempted from `behavior.scraping` so normal SPA
/// navigation never triggers false scraping bans.
pub(crate) fn is_framework_prefetch(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return false;
    }
    if headers
        .get("next-router-prefetch")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1")
    {
        return true;
    }
    for name in ["sec-purpose", "purpose"] {
        if headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("prefetch"))
        {
            return true;
        }
    }
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/_next/data/")
        || lower.ends_with("/__data.json")
        || lower.ends_with("/_payload.json")
}

/// Fail-closed static-asset check for Asymmetric Gravity: exempt a `GET`/`HEAD`
/// path only when every decoded, normalized, and matrix-stripped form is a
/// static asset and contains no parent-segment traversal (`..`).
pub(crate) fn all_path_forms_static(path: &str) -> bool {
    let forms = crate::request_view::path_forms(path);
    !forms.is_empty()
        && forms.iter().all(|form| {
            if form.contains("..") || !is_static_asset(form) {
                return false;
            }
            if form.contains(';') {
                let stripped = without_matrix_params(form);
                if !is_static_asset(&stripped) {
                    return false;
                }
                if let Some(normalized) = normalize_path(&stripped)
                    && !is_static_asset(&normalized)
                {
                    return false;
                }
            }
            true
        })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn is_allowlisted(ip: IpAddr, allowlist: &[IpNet]) -> bool {
    allowlist.iter().any(|network| network.contains(ip))
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => IpAddr::V4(mapped),
            None => IpAddr::V6(address),
        },
        address => address,
    }
}

pub(crate) fn tracking_key(ip: IpAddr, config: &Protection) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V6(address) => IpAddr::V6(mask_ipv6(address, config.aggregate_ipv6_prefix)),
        address => address,
    }
}

fn mask_ipv6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix >= 128 {
        return address;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    };
    Ipv6Addr::from(u128::from(address) & mask)
}

fn shard_index(ip: IpAddr) -> usize {
    match ip {
        IpAddr::V4(address) => (u32::from(address) as usize) % SHARD_COUNT,
        IpAddr::V6(address) => {
            let mut hash = 0usize;
            for chunk in address.octets().chunks(8) {
                let mut value = 0u64;
                for byte in chunk {
                    value = value.wrapping_mul(31).wrapping_add(u64::from(*byte));
                }
                hash = hash.wrapping_mul(31).wrapping_add(value as usize);
            }
            hash % SHARD_COUNT
        }
    }
}

fn evict_stale(entries: &mut HashMap<IpAddr, Entry>, now: Instant) {
    entries.retain(|_, entry| {
        entry.connections > 0
            || entry.banned_until.is_some_and(|until| until > now)
            || entry
                .decoy_coupling
                .as_ref()
                .is_some_and(|state| state.engaged_until > now)
            || now.saturating_duration_since(entry.last_seen) < STALE_AFTER
    });
}

/// Remove the least recently seen entry that is neither connected nor banned.
/// Used only when the tracking table is otherwise full, so an attacker that
/// occupies every slot cannot deny service to new sources.
fn evict_oldest(entries: &mut HashMap<IpAddr, Entry>, now: Instant) -> bool {
    let candidate = entries
        .iter()
        .filter(|(_, entry)| {
            entry.connections == 0 && !entry.banned_until.is_some_and(|until| until > now)
        })
        .take(EVICT_SCAN_LIMIT)
        .min_by_key(|(_, entry)| (entry_security_rank(entry, now), entry.last_seen))
        .map(|(key, _)| *key);
    candidate.is_some_and(|key| entries.remove(&key).is_some())
}

/// Evict entries without security history first. A source behind a trusted
/// proxy can create many tracked client entries; losing a ban count or an
/// active behavioral window to table pressure would reset an attacker's
/// escalation.
fn entry_security_rank(entry: &Entry, now: Instant) -> u8 {
    if entry.ban_count > 0
        || entry.behavior.flags != 0
        || entry.behavior.auth_failures > 0
        || entry.behavior.global_auth_failures > 0
        || entry.violations > 0
        || entry
            .decoy_coupling
            .as_ref()
            .is_some_and(|state| state.engaged_until > now)
    {
        1
    } else {
        0
    }
}

fn evict_rule_oldest(entries: &mut HashMap<(RuleLimitKey, IpAddr), RuleBucket>) -> bool {
    let candidate = entries
        .iter()
        .min_by_key(|(_, bucket)| bucket.last_seen)
        .map(|(key, _)| key.clone());
    candidate.is_some_and(|key| entries.remove(&key).is_some())
}

fn reserve_slot(counter: &AtomicUsize, limit: usize) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Relaxed, |count| {
            (count < limit).then(|| count + 1)
        })
        .is_ok()
}

fn escalated_duration(base: Duration, max: Duration, ban_count: u32) -> Duration {
    let shift = ban_count.saturating_sub(1).min(16);
    let factor = 1u32 << shift;
    base.checked_mul(factor).unwrap_or(max).min(max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AuthConfig, BanConfig, EnumerationConfig, GlobalAuthConfig, ScrapingConfig, SequenceConfig,
    };

    fn config() -> Protection {
        Protection {
            enabled: true,
            mode: crate::config::EnforcementMode::Blocking,
            allowlist: Vec::new(),
            max_connections_per_ip: 32,
            max_connections: 1024,
            requests_per_second: 1.0,
            burst: 2.0,
            global_requests_per_second: 1000.0,
            max_tracked_ips: 100,
            aggregate_ipv6_prefix: 64,
            ban: BanConfig {
                violations: 2,
                window: Duration::from_secs(10),
                duration: Duration::from_secs(60),
                max_duration: Duration::from_secs(600),
                obfuscate_retry_after: false,
                retry_after_min: Duration::from_secs(30),
                retry_after_max: Duration::from_secs(90),
                probe_extension: Duration::ZERO,
            },
            behavior: BehaviorConfig::default(),
        }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("valid IP")
    }

    #[tokio::test(start_paused = true)]
    async fn burst_allows_then_rate_limits() {
        let state = ProtectionState::new();
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config()),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config()),
            Decision::Allow
        );
        let decision = state.check_request(ip("10.0.0.1"), &config());
        assert!(matches!(decision, Decision::RateLimited { .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn throttle_logs_are_aggregated_per_source() {
        let state = ProtectionState::new();
        let config = config();
        let source = ip("10.0.0.1");
        assert_eq!(state.check_request(source, &config), Decision::Allow);

        let now = Instant::now();
        let decision = Decision::RateLimited {
            retry_after: Duration::from_millis(10),
        };
        let first = state
            .record_throttle_at(source, &config, decision, now)
            .expect("first rejection is logged");
        assert_eq!(first.suppressed, 0);
        assert!(
            state
                .record_throttle_at(source, &config, decision, now + Duration::from_secs(1))
                .is_none()
        );
        let next = state
            .record_throttle_at(source, &config, decision, now + Duration::from_secs(10))
            .expect("next interval is logged");
        assert_eq!(next.suppressed, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_ban_bypasses_the_rate_limit_log_interval() {
        let state = ProtectionState::new();
        let config = config();
        let source = ip("10.0.0.1");
        assert_eq!(state.check_request(source, &config), Decision::Allow);

        let now = Instant::now();
        assert!(
            state
                .record_throttle_at(
                    source,
                    &config,
                    Decision::RateLimited {
                        retry_after: Duration::from_millis(10),
                    },
                    now,
                )
                .is_some()
        );
        assert!(
            state
                .record_throttle_at(
                    source,
                    &config,
                    Decision::Banned {
                        retry_after: Duration::from_secs(60),
                    },
                    now + Duration::from_secs(1),
                )
                .is_some(),
            "a ban is logged even when the rate-limit line was just emitted"
        );
        assert!(
            state
                .record_throttle_at(
                    source,
                    &config,
                    Decision::Banned {
                        retry_after: Duration::from_secs(59),
                    },
                    now + Duration::from_secs(2),
                )
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inspection_cost_consumes_extra_tokens() {
        let state = ProtectionState::new();
        let config = config();
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.charge_inspection(ip("10.0.0.1"), &config, 256 * 1024),
            Decision::Allow
        );
        assert!(matches!(
            state.charge_inspection(ip("10.0.0.1"), &config, 256 * 1024),
            Decision::RateLimited { .. }
        ));

        let mut allowlisted = config;
        allowlisted.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        assert_eq!(
            state.charge_inspection(ip("10.0.0.2"), &allowlisted, 1024 * 1024),
            Decision::Allow
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tokens_refill_over_time() {
        let state = ProtectionState::new();
        let config = config();
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::RateLimited { .. }
        ));

        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_violations_lead_to_ban() {
        let state = ProtectionState::new();
        let config = config();

        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::RateLimited { .. }
        ));
        let decision = state.check_request(ip("10.0.0.1"), &config);
        assert!(matches!(decision, Decision::Banned { .. }));

        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Banned { .. }
        ));

        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ban_precheck_reports_tracked_bans_only() {
        let state = ProtectionState::new();
        let config = config();
        assert!(state.check_banned(ip("10.0.0.1"), &config).is_none());

        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::RateLimited { .. }
        ));
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Banned { .. }
        ));

        assert!(matches!(
            state.check_banned(ip("10.0.0.1"), &config),
            Some(Decision::Banned { .. })
        ));
        assert!(state.check_banned(ip("10.0.0.2"), &config).is_none());

        let mut allowlisted = config.clone();
        allowlisted.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        assert!(state.check_banned(ip("10.0.0.1"), &allowlisted).is_none());

        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(state.check_banned(ip("10.0.0.1"), &config).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn allowlist_is_exempt() {
        let state = ProtectionState::new();
        let mut config = config();
        config.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        for _ in 0..10 {
            assert_eq!(
                state.check_request(ip("10.0.0.1"), &config),
                Decision::Allow
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_protection_allows_everything() {
        let state = ProtectionState::new();
        let mut config = config();
        config.enabled = false;
        for _ in 0..10 {
            assert_eq!(
                state.check_request(ip("10.0.0.1"), &config),
                Decision::Allow
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn global_connection_budget_is_enforced() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_connections = 2;

        let first = state.try_acquire_connection(ip("10.0.0.1"), &config);
        let second = state.try_acquire_connection(ip("10.0.0.2"), &config);
        assert!(first.is_some());
        assert!(second.is_some());
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.3"), &config)
                .is_none()
        );

        drop(first);
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.3"), &config)
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn per_ip_connection_budget_is_enforced() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_connections_per_ip = 1;

        let guard = state.try_acquire_connection(ip("10.0.0.1"), &config);
        assert!(guard.is_some());
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.1"), &config)
                .is_none()
        );
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.2"), &config)
                .is_some()
        );

        drop(guard);
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.1"), &config)
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn global_rate_guard_sheds_load() {
        let state = ProtectionState::new();
        let mut config = config();
        config.global_requests_per_second = 2.0;

        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.2"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.3"), &config),
            Decision::Overloaded { .. }
        ));

        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            state.check_request(ip("10.0.0.4"), &config),
            Decision::Allow
        );
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_addresses_in_one_prefix_share_budget() {
        let state = ProtectionState::new();
        let config = config();

        assert_eq!(
            state.check_request(ip("2001:db8:1:2::1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("2001:db8:1:2::2"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("2001:db8:1:2::3"), &config),
            Decision::RateLimited { .. }
        ));
        assert!(matches!(
            state.check_request(ip("2001:db8:1:2::4"), &config),
            Decision::Banned { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_prefixes_are_tracked_separately() {
        let state = ProtectionState::new();
        let config = config();

        assert_eq!(
            state.check_request(ip("2001:db8:1:2::1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("2001:db8:1:3::1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("2001:db8:1:3::2"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("2001:db8:1:3::3"), &config),
            Decision::RateLimited { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_prefix_128_tracks_each_address() {
        let state = ProtectionState::new();
        let mut config = config();
        config.aggregate_ipv6_prefix = 128;

        assert_eq!(
            state.check_request(ip("2001:db8::1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("2001:db8::2"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("2001:db8::1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("2001:db8::1"), &config),
            Decision::RateLimited { .. }
        ));
        assert_eq!(
            state.check_request(ip("2001:db8::2"), &config),
            Decision::Allow
        );
    }

    #[tokio::test(start_paused = true)]
    async fn v4_mapped_addresses_share_ipv4_state() {
        let state = ProtectionState::new();
        let config = config();

        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("::ffff:10.0.0.1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::RateLimited { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn v4_mapped_addresses_match_ipv4_allowlist() {
        let state = ProtectionState::new();
        let mut config = config();
        config.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        for _ in 0..10 {
            assert_eq!(
                state.check_request(ip("::ffff:10.0.0.1"), &config),
                Decision::Allow
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn per_ip_connection_budget_aggregates_ipv6_prefix() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_connections_per_ip = 1;

        let guard = state.try_acquire_connection(ip("2001:db8::1"), &config);
        assert!(guard.is_some());
        assert!(
            state
                .try_acquire_connection(ip("2001:db8::2"), &config)
                .is_none()
        );
        assert!(
            state
                .try_acquire_connection(ip("2001:db8:0:1::1"), &config)
                .is_some()
        );

        drop(guard);
        assert!(
            state
                .try_acquire_connection(ip("2001:db8::2"), &config)
                .is_some()
        );
    }

    fn rule_limit(requests: u32, window_secs: u64) -> RuleLimit {
        RuleLimit {
            requests,
            window: Duration::from_secs(window_secs),
        }
    }

    fn rule_key(number: u32) -> RuleLimitKey {
        Arc::new(("test".to_owned(), number.to_string()))
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limit_allows_burst_then_blocks() {
        let state = ProtectionState::new();
        let config = config();
        let limit = rule_limit(2, 10);

        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
        assert!(!state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limit_refills_over_time() {
        let state = ProtectionState::new();
        let config = config();
        let limit = rule_limit(2, 10);

        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
        assert!(!state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));

        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limits_are_isolated_per_rule_and_source() {
        let state = ProtectionState::new();
        let config = config();
        let limit = rule_limit(1, 10);

        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));
        assert!(!state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &config));

        assert!(state.check_rule_limit(&rule_key(8), ip("10.0.0.1"), &limit, &config));
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.2"), &limit, &config));
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limit_aggregates_ipv6_prefixes() {
        let state = ProtectionState::new();
        let config = config();
        let limit = rule_limit(1, 10);

        assert!(state.check_rule_limit(&rule_key(7), ip("2001:db8:1:2::1"), &limit, &config));
        assert!(!state.check_rule_limit(&rule_key(7), ip("2001:db8:1:2::2"), &limit, &config));
    }

    #[tokio::test(start_paused = true)]
    async fn rule_limit_skips_allowlisted_and_disabled_sources() {
        let state = ProtectionState::new();
        let limit = rule_limit(1, 10);

        let mut allowlisted = config();
        allowlisted.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &allowlisted));
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.1"), &limit, &allowlisted));

        let mut disabled = config();
        disabled.enabled = false;
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.9"), &limit, &disabled));
        assert!(state.check_rule_limit(&rule_key(7), ip("10.0.0.9"), &limit, &disabled));
    }

    #[tokio::test(start_paused = true)]
    async fn full_tracking_is_global_and_does_not_permit_untracked_sources() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_tracked_ips = 1;
        let first = state
            .try_acquire_connection(ip("10.0.0.1"), &config)
            .expect("first connection");
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.2"), &config)
                .is_none()
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.2"), &config),
            Decision::Overloaded { .. }
        ));
        assert_eq!(state.tracked_ips.load(Ordering::Relaxed), 1);
        drop(first);
        tokio::time::advance(STALE_AFTER).await;
        assert!(
            state
                .try_acquire_connection(ip("10.0.0.2"), &config)
                .is_some()
        );
        assert_eq!(state.tracked_ips.load(Ordering::Relaxed), 1);

        let limit = rule_limit(1, 3600);
        assert!(state.check_rule_limit(&rule_key(1), ip("10.0.0.1"), &limit, &config));
        assert!(
            state.check_rule_limit(&rule_key(2), ip("10.0.0.2"), &limit, &config),
            "a full rule table must evict an old bucket instead of locking out a new source"
        );
        assert_eq!(state.tracked_rules.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(state.check_rule_limit(&rule_key(2), ip("10.0.0.2"), &limit, &config));
    }

    #[tokio::test(start_paused = true)]
    async fn full_tracking_evicts_the_oldest_idle_source() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_tracked_ips = 2;

        // These IPv4 addresses share one shard: 10.0.0.1, .17, and .33 all
        // hash to shard 1, so the third admission must evict within the shard.
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            state.check_request(ip("10.0.0.17"), &config),
            Decision::Allow
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            matches!(
                state.check_request(ip("10.0.0.33"), &config),
                Decision::Allow
            ),
            "a full table must admit a new source by evicting an idle one"
        );
        assert_eq!(state.tracked_ips.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_shard_does_not_deny_tracking_to_other_shards() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_tracked_ips = 2;

        // 10.0.0.1 and .17 share shard 1; 10.0.0.2 maps elsewhere.
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            state.check_request(ip("10.0.0.17"), &config),
            Decision::Allow
        ));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            matches!(
                state.check_request(ip("10.0.0.2"), &config),
                Decision::Allow
            ),
            "a source from another shard must still be tracked"
        );
        assert_eq!(state.tracked_ips.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn exempt_connections_are_measured_without_consuming_budgets() {
        let state = Arc::new(ProtectionState::new());
        let mut config = config();
        config.max_connections = 1;
        config.allowlist = vec!["10.0.0.0/8".parse().expect("allowlist")];
        let first = state
            .try_acquire_connection(ip("10.0.0.1"), &config)
            .expect("regular connection");
        let exempt = state
            .try_acquire_connection(ip("10.0.0.2"), &config)
            .expect("exempt connection");
        config.enabled = false;
        let disabled = state
            .try_acquire_connection(ip("10.0.0.3"), &config)
            .expect("disabled protection");
        assert_eq!(state.active_connections(), 3);
        drop((first, exempt, disabled));
        assert_eq!(state.active_connections(), 0);
    }

    #[tokio::test]
    async fn tiny_positive_rates_never_panic() {
        let state = ProtectionState::new();
        let mut config = config();
        config.requests_per_second = 1e-300;
        config.burst = 1.0;
        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::RateLimited { .. }
        ));
    }

    #[test]
    fn tracking_key_masks_ipv6_to_prefix() {
        let mut config = config();
        config.aggregate_ipv6_prefix = 56;
        assert_eq!(
            tracking_key(ip("2001:db8:aa:bb::1"), &config),
            ip("2001:db8:aa::")
        );
        assert_eq!(tracking_key(ip("10.0.0.1"), &config), ip("10.0.0.1"));
        assert_eq!(tracking_key(ip("::ffff:10.0.0.1"), &config), ip("10.0.0.1"));
    }

    #[test]
    fn lock_recovers_from_poisoned_mutex() {
        let mutex = Arc::new(Mutex::new(1u32));
        let clone = Arc::clone(&mutex);
        let _ = std::thread::spawn(move || {
            let _guard = clone.lock().expect("lock");
            panic!("poison the mutex");
        })
        .join();
        assert_eq!(*lock(&mutex), 1);
    }

    fn auth_paths(patterns: &[&str]) -> RegexSet {
        RegexSet::new(patterns).expect("valid auth paths")
    }

    fn behavior_config() -> BehaviorConfig {
        BehaviorConfig {
            enabled: true,
            window: Duration::from_secs(60),
            min_requests: 3,
            enumeration: EnumerationConfig {
                enabled: true,
                action: BehaviorAction::Log,
                not_found_ratio: 0.5,
                distinct_paths: 2,
                detect_spa_soft_404: true,
                count_server_errors: true,
            },
            auth: AuthConfig {
                enabled: false,
                action: BehaviorAction::Log,
                min_failures: 2,
                paths: auth_paths(&[r"^/login$"]),
                success: Vec::new(),
            },
            global_auth: GlobalAuthConfig {
                enabled: false,
                window: Duration::from_secs(60),
                min_failures: 2,
                action: BehaviorAction::Log,
                ban: Duration::from_secs(60),
            },
            scraping: ScrapingConfig {
                enabled: false,
                action: BehaviorAction::Log,
                min_requests: 3,
                distinct_paths: 2,
            },
            session: crate::config::SessionConfig {
                enabled: false,
                cookies: Vec::new(),
                baseline_min_observations: 2,
                baseline_ttl: Duration::from_secs(30 * 24 * 60 * 60),
                max_tracked: 100,
                taint_ttl: Duration::from_secs(900),
                taint_fast_ban_blocks: 3,
                track_bearer: true,
                propagate_decoy_coupling: true,
                retroactive_taint_window: Duration::from_secs(300),
            },
            sequence: SequenceConfig {
                enabled: false,
                action: BehaviorAction::Log,
                short_window: Duration::from_secs(10),
                long_window: Duration::from_secs(3600),
                half_life: Duration::from_secs(1800),
                threshold: 3.0,
                min_windows: 2,
                min_dimensions: 1,
                ban: Duration::from_secs(60),
            },
            probing: crate::config::ProbingConfig {
                enabled: false,
                action: BehaviorAction::Log,
                window: Duration::from_secs(120),
                min_blocks: 8,
                min_rules: 2,
                ban: Duration::from_secs(120),
            },
            under_fire: crate::config::UnderFireConfig {
                enabled: false,
                action: BehaviorAction::Log,
                window: Duration::from_secs(60),
                min_blocks: 12,
                min_sources: 2,
                ban: Duration::from_secs(120),
            },
        }
    }

    fn sequence_config() -> BehaviorConfig {
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = false;
        behavior.global_auth.enabled = false;
        behavior.scraping.enabled = false;
        behavior.sequence.enabled = true;
        behavior
    }

    fn behavior_state(config: &Protection) -> ProtectionState {
        let state = ProtectionState::new();
        assert_eq!(state.check_request(ip("10.0.0.1"), config), Decision::Allow);
        state
    }

    #[tokio::test(start_paused = true)]
    async fn enumeration_flags_after_all_thresholds() {
        let mut config = config();
        config.behavior = behavior_config();
        let state = behavior_state(&config);

        let first =
            state.observe_response(ip("10.0.0.1"), "/missing-a", StatusCode::NOT_FOUND, &config);
        assert!(first.source.is_none());
        assert!(first.observed_not_found);
        let second =
            state.observe_response(ip("10.0.0.1"), "/missing-b", StatusCode::NOT_FOUND, &config);
        assert!(second.source.is_none());
        let third =
            state.observe_response(ip("10.0.0.1"), "/missing-c", StatusCode::NOT_FOUND, &config);
        let flag = third.source.expect("enumeration flag");
        assert_eq!(flag.signal, BehaviorSignal::Enumeration);
        assert_eq!(flag.action, BehaviorAction::Log);
        assert_eq!(flag.requests, 3);
        assert_eq!(flag.not_found, 3);
        assert!(flag.distinct_paths >= 2);
        assert!(flag.ban.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn server_error_scan_flags_enumeration_and_can_be_disabled() {
        let mut config = config();
        config.behavior = behavior_config();
        let state = behavior_state(&config);
        for path in ["/missing-a", "/missing-b", "/missing-c"] {
            let outcome = state.observe_response(
                ip("10.0.0.1"),
                path,
                StatusCode::INTERNAL_SERVER_ERROR,
                &config,
            );
            if path == "/missing-c" {
                let flag = outcome.source.expect("5xx enumeration flag");
                assert_eq!(flag.signal, BehaviorSignal::Enumeration);
                assert_eq!(flag.not_found, 3);
            } else {
                assert!(outcome.source.is_none());
            }
        }

        let mut disabled = config;
        disabled.behavior.enumeration.count_server_errors = false;
        let state = behavior_state(&disabled);
        for path in ["/missing-a", "/missing-b", "/missing-c"] {
            let outcome = state.observe_response(
                ip("10.0.0.2"),
                path,
                StatusCode::INTERNAL_SERVER_ERROR,
                &disabled,
            );
            assert!(outcome.source.is_none());
            assert!(!outcome.observed_not_found);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn server_errors_do_not_feed_sequence_not_found_evidence() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.enumeration.count_server_errors = true;
        behavior.sequence.enabled = true;
        behavior.sequence.threshold = 100.0;
        behavior.sequence.min_windows = 1;
        behavior.sequence.min_dimensions = 1;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let outcome = state.observe_response(
            ip("10.0.0.1"),
            "/missing-500",
            StatusCode::INTERNAL_SERVER_ERROR,
            &config,
        );
        assert!(!outcome.observed_sequence);
        assert!(!outcome.observed_not_found);

        let outcome = state.observe_response(
            ip("10.0.0.1"),
            "/missing-404",
            StatusCode::NOT_FOUND,
            &config,
        );
        assert!(outcome.observed_sequence);
    }

    #[tokio::test(start_paused = true)]
    async fn normal_traffic_does_not_flag_enumeration() {
        let mut config = config();
        config.behavior = behavior_config();
        let state = behavior_state(&config);

        for path in ["/", "/api/items", "/api/items/1"] {
            let outcome = state.observe_response(ip("10.0.0.1"), path, StatusCode::OK, &config);
            assert!(outcome.source.is_none());
            assert!(!outcome.observed_not_found);
        }
        let outcome = state.observe_response(
            ip("10.0.0.1"),
            "/api/items/2",
            StatusCode::NOT_FOUND,
            &config,
        );
        assert!(outcome.source.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn static_404s_are_excluded_from_the_numerator() {
        let mut config = config();
        config.behavior = behavior_config();
        let state = behavior_state(&config);

        for path in ["/app.js", "/style.css", "/favicon.ico", "/missing.png"] {
            let outcome =
                state.observe_response(ip("10.0.0.1"), path, StatusCode::NOT_FOUND, &config);
            assert!(outcome.source.is_none());
            assert!(!outcome.observed_not_found);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn auth_failures_flag_only_on_auth_paths() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = true;
        behavior.auth.min_failures = 2;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let first = state.observe_response(
            ip("10.0.0.1"),
            "/api/users",
            StatusCode::UNAUTHORIZED,
            &config,
        );
        assert!(first.source.is_none());
        assert!(!first.observed_auth_failure);

        let second =
            state.observe_response(ip("10.0.0.1"), "/login", StatusCode::UNAUTHORIZED, &config);
        assert!(second.source.is_none());
        assert!(second.observed_auth_failure);

        let third =
            state.observe_response(ip("10.0.0.1"), "/login", StatusCode::FORBIDDEN, &config);
        let flag = third.source.expect("auth flag");
        assert_eq!(flag.signal, BehaviorSignal::AuthAbuse);
        assert_eq!(flag.auth_failures, 2);
        assert!(flag.ban.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn auth_paths_are_normalized_and_percent_decoded() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = true;
        behavior.auth.min_failures = 2;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let encoded = state.observe_response(
            ip("10.0.0.1"),
            "/%6cogin",
            StatusCode::UNAUTHORIZED,
            &config,
        );
        assert!(encoded.source.is_none());
        assert!(encoded.observed_auth_failure);

        let duplicate_slash =
            state.observe_response(ip("10.0.0.1"), "//login", StatusCode::UNAUTHORIZED, &config);
        assert!(duplicate_slash.source.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn auth_success_matches_configured_method_status_and_normalized_path() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.auth.enabled = true;
        behavior.auth.success = vec![crate::config::AuthSuccessEndpoint {
            path: Regex::new(r"^/login$").expect("valid regex"),
            methods: vec!["POST".to_owned()],
            statuses: vec![302],
        }];
        config.behavior = behavior;
        let state = behavior_state(&config);
        let source = ip("10.0.0.1");

        assert!(state.auth_success(source, &Method::POST, "/login", StatusCode::FOUND, &config));
        assert!(state.auth_success(
            source,
            &Method::POST,
            "/%6cogin",
            StatusCode::FOUND,
            &config
        ));
        assert!(state.auth_success(
            source,
            &Method::POST,
            "/login;jsessionid=abc",
            StatusCode::FOUND,
            &config
        ));
        assert!(!state.auth_success(source, &Method::GET, "/login", StatusCode::FOUND, &config));
        assert!(!state.auth_success(source, &Method::POST, "/login", StatusCode::OK, &config));
        assert!(!state.auth_success(
            source,
            &Method::POST,
            "/api/users",
            StatusCode::FOUND,
            &config
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn auth_success_honors_the_protection_and_allowlist_boundary() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.auth.enabled = true;
        behavior.auth.success = vec![crate::config::AuthSuccessEndpoint {
            path: Regex::new(r"^/login$").expect("valid regex"),
            methods: vec!["POST".to_owned()],
            statuses: vec![200],
        }];
        config.behavior = behavior;
        let state = behavior_state(&config);
        let source = ip("10.0.0.1");

        let mut allowlisted = config.clone();
        allowlisted.allowlist = vec!["10.0.0.0/8".parse().expect("valid CIDR")];
        assert!(!state.auth_success(
            source,
            &Method::POST,
            "/login",
            StatusCode::OK,
            &allowlisted
        ));

        let mut disabled = config.clone();
        disabled.enabled = false;
        assert!(!state.auth_success(source, &Method::POST, "/login", StatusCode::OK, &disabled));

        let mut no_success = config;
        no_success.behavior.auth.success.clear();
        assert!(!state.auth_success(source, &Method::POST, "/login", StatusCode::OK, &no_success));
    }

    #[tokio::test(start_paused = true)]
    async fn global_auth_failures_aggregate_across_sources() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = false;
        behavior.global_auth.enabled = true;
        behavior.global_auth.min_failures = 2;
        config.behavior = behavior;
        let state = ProtectionState::new();

        let first =
            state.observe_response(ip("10.0.0.1"), "/login", StatusCode::UNAUTHORIZED, &config);
        assert!(first.global.is_none());
        assert!(first.observed_auth_failure);

        let second =
            state.observe_response(ip("10.0.0.2"), "/login", StatusCode::UNAUTHORIZED, &config);
        let flag = second.global.expect("global auth flag");
        assert_eq!(flag.failures, 2);
        assert!(second.source.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn global_auth_block_applies_to_auth_paths_and_expires() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = false;
        behavior.global_auth.enabled = true;
        behavior.global_auth.min_failures = 2;
        behavior.global_auth.action = BehaviorAction::Block;
        behavior.global_auth.ban = Duration::from_secs(5);
        config.behavior = behavior;
        let state = ProtectionState::new();

        assert_eq!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Allow
        );
        assert_eq!(
            state.check_request(ip("10.0.0.2"), &config),
            Decision::Allow
        );
        state.observe_response(ip("10.0.0.1"), "/login", StatusCode::UNAUTHORIZED, &config);
        state.observe_response(ip("10.0.0.2"), "/login", StatusCode::UNAUTHORIZED, &config);
        assert!(
            state
                .global_auth_block(ip("10.0.0.1"), "/login", &config)
                .is_some(),
            "a source that contributed failures is covered by the global block"
        );
        assert!(
            state
                .global_auth_block(ip("10.0.0.3"), "/login", &config)
                .is_none(),
            "a clean source must not be locked out by a distributed attack"
        );
        assert!(
            state
                .global_auth_block(ip("10.0.0.1"), "/health", &config)
                .is_none()
        );

        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(
            state
                .global_auth_block(ip("10.0.0.1"), "/login", &config)
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn scraping_flags_200_only_path_walks() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.enumeration.enabled = false;
        behavior.auth.enabled = false;
        behavior.scraping.enabled = true;
        behavior.scraping.min_requests = 3;
        behavior.scraping.distinct_paths = 2;
        config.behavior = behavior;
        let state = behavior_state(&config);

        for path in ["/articles/1", "/articles/2", "/articles/3"] {
            let outcome = state.observe_response(ip("10.0.0.1"), path, StatusCode::OK, &config);
            if path == "/articles/3" {
                let flag = outcome.source.expect("scraping flag");
                assert_eq!(flag.signal, BehaviorSignal::Scraping);
                assert_eq!(flag.content, 3);
                assert_eq!(flag.distinct_paths, 3);
            } else {
                assert!(outcome.source.is_none());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn behavior_block_applies_a_ban() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.min_requests = 1;
        behavior.enumeration.distinct_paths = 1;
        behavior.enumeration.not_found_ratio = 0.0;
        behavior.enumeration.action = BehaviorAction::Block;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let outcome =
            state.observe_response(ip("10.0.0.1"), "/missing", StatusCode::NOT_FOUND, &config);
        let flag = outcome.source.expect("enumeration flag");
        assert_eq!(flag.action, BehaviorAction::Block);
        assert_eq!(flag.ban, Some(Duration::from_secs(60)));
        assert!(matches!(
            state.check_request(ip("10.0.0.1"), &config),
            Decision::Banned { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn behavior_window_rollover_resets_counters() {
        let mut config = config();
        let mut behavior = behavior_config();
        behavior.min_requests = 2;
        behavior.enumeration.distinct_paths = 1;
        behavior.enumeration.not_found_ratio = 0.5;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let first =
            state.observe_response(ip("10.0.0.1"), "/missing", StatusCode::NOT_FOUND, &config);
        assert!(first.source.is_none());
        let second = state.observe_response(
            ip("10.0.0.1"),
            "/missing-two",
            StatusCode::NOT_FOUND,
            &config,
        );
        assert!(second.source.is_some());

        tokio::time::advance(Duration::from_secs(61)).await;

        let third = state.observe_response(
            ip("10.0.0.1"),
            "/other-missing",
            StatusCode::NOT_FOUND,
            &config,
        );
        assert!(third.source.is_none());
        assert!(third.observed_not_found);
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_requires_a_later_window() {
        let mut config = config();
        config.behavior = sequence_config();
        let state = behavior_state(&config);
        let source = ip("10.0.0.1");
        let observe = |state: &ProtectionState| {
            state.observe_sequence(
                source,
                &config,
                SequenceKind::RuleBlock,
                "/admin",
                Some("probe"),
            )
        };

        for _ in 0..2 {
            let outcome = observe(&state);
            assert!(outcome.recorded);
            assert!(outcome.flag.is_none(), "one short window is not continuity");
        }

        tokio::time::advance(Duration::from_secs(11)).await;
        let outcome = observe(&state);
        let flag = outcome.flag.expect("sequence flag");
        assert_eq!(flag.windows, 2);
        assert!(flag.score >= config.behavior.sequence.threshold);
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_requires_two_evidence_kinds() {
        let mut config = config();
        let mut behavior = sequence_config();
        behavior.sequence.min_dimensions = 2;
        config.behavior = behavior;
        let state = behavior_state(&config);
        let source = ip("10.0.0.1");

        state.observe_sequence(
            source,
            &config,
            SequenceKind::RuleBlock,
            "/admin",
            Some("probe"),
        );
        tokio::time::advance(Duration::from_secs(11)).await;
        let outcome = state.observe_sequence(
            source,
            &config,
            SequenceKind::RuleBlock,
            "/admin",
            Some("probe"),
        );
        assert!(
            outcome.flag.is_none(),
            "one evidence kind is not progression"
        );

        tokio::time::advance(Duration::from_secs(11)).await;
        let outcome = state.observe_sequence(
            source,
            &config,
            SequenceKind::StructuralReject,
            "/admin",
            Some("probe"),
        );
        assert!(outcome.flag.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_scores_a_retry_with_a_different_encoding() {
        let mut config = config();
        let mut behavior = sequence_config();
        behavior.sequence.threshold = 7.0;
        behavior.sequence.min_windows = 1;
        config.behavior = behavior;
        let state = behavior_state(&config);

        let source = ip("10.0.0.1");
        let first = state.observe_sequence(source, &config, SequenceKind::RuleBlock, "/a//b", None);
        assert!(first.flag.is_none());
        let second = state.observe_sequence(source, &config, SequenceKind::RuleBlock, "/a/b", None);
        assert!(
            second.flag.is_some(),
            "a variant retry earns the extra weight"
        );

        let other = ip("10.0.0.2");
        assert_eq!(state.check_request(other, &config), Decision::Allow);
        state.observe_sequence(other, &config, SequenceKind::RuleBlock, "/a//b", None);
        let repeat = state.observe_sequence(other, &config, SequenceKind::RuleBlock, "/a//b", None);
        assert!(
            repeat.flag.is_none(),
            "an identical retry stays below the threshold"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn session_country_mismatch_records_sequence_evidence() {
        let mut config = config();
        let mut behavior = sequence_config();
        behavior.sequence.min_windows = 1;
        behavior.sequence.threshold = 2.0;
        behavior.sequence.action = BehaviorAction::Log;
        config.behavior = behavior;
        let state = behavior_state(&config);
        let outcome = state.observe_sequence(
            ip("10.0.0.1"),
            &config,
            SequenceKind::SessionCountryMismatch,
            "/account",
            None,
        );
        assert!(outcome.recorded);
        let flag = outcome.flag.expect("session evidence threshold");
        assert_eq!(flag.kinds & (1 << 6), 1 << 6);
        assert_eq!(flag.action, BehaviorAction::Log);
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_block_applies_a_ban_and_resets_evidence() {
        let mut config = config();
        let mut behavior = sequence_config();
        behavior.sequence.min_windows = 1;
        behavior.sequence.action = BehaviorAction::Block;
        config.behavior = behavior;
        let state = behavior_state(&config);
        let source = ip("10.0.0.1");

        let outcome = state.observe_sequence(
            source,
            &config,
            SequenceKind::RuleBlock,
            "/admin",
            Some("probe"),
        );
        let flag = outcome.flag.expect("sequence flag");
        assert_eq!(flag.action, BehaviorAction::Block);
        assert_eq!(flag.ban, Some(Duration::from_secs(60)));
        assert!(matches!(
            state.check_request(source, &config),
            Decision::Banned { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn sequence_ignores_disabled_and_allowlisted_sources() {
        let mut config = config();
        config.behavior = sequence_config();
        config.allowlist = vec!["10.0.0.0/8".parse().expect("allowlist")];
        let state = ProtectionState::new();
        let outcome = state.observe_sequence(
            ip("10.0.0.1"),
            &config,
            SequenceKind::RuleBlock,
            "/admin",
            None,
        );
        assert!(!outcome.recorded);

        config.allowlist.clear();
        config.enabled = false;
        let outcome = state.observe_sequence(
            ip("10.0.0.1"),
            &config,
            SequenceKind::RuleBlock,
            "/admin",
            None,
        );
        assert!(!outcome.recorded);
    }

    #[tokio::test(start_paused = true)]
    async fn allowlisted_and_disabled_sources_observe_nothing() {
        let mut config = config();
        config.behavior = behavior_config();
        config.allowlist = vec!["10.0.0.0/8".parse().expect("allowlist")];
        let state = ProtectionState::new();
        let outcome =
            state.observe_response(ip("10.0.0.1"), "/missing", StatusCode::NOT_FOUND, &config);
        assert!(outcome.source.is_none());
        assert!(!outcome.observed_not_found);

        config.allowlist.clear();
        config.enabled = false;
        let outcome =
            state.observe_response(ip("10.0.0.1"), "/missing", StatusCode::NOT_FOUND, &config);
        assert!(outcome.source.is_none());
        assert!(!outcome.observed_not_found);
    }

    #[test]
    fn behavior_estimate_is_approximately_the_distinct_path_count() {
        let mut entry = BehaviorEntry::new(Instant::now());
        for index in 0..40 {
            entry.add_path(&format!("/missing-{index}"));
        }
        let estimate = entry.distinct_paths();
        assert!((35..=45).contains(&estimate), "estimate: {estimate}");
    }

    #[tokio::test(start_paused = true)]
    async fn observing_a_missing_source_entry_is_a_no_op() {
        let mut config = config();
        config.behavior = behavior_config();
        let state = ProtectionState::new();
        let outcome =
            state.observe_response(ip("10.0.0.1"), "/missing", StatusCode::NOT_FOUND, &config);
        assert!(outcome.source.is_none());
    }

    #[test]
    fn auth_paths_match_servlet_matrix_parameters() {
        let paths = auth_paths(&[r"^/login$"]);
        assert!(auth_path_matches(&paths, "/login"));
        assert!(auth_path_matches(&paths, "/login;jsessionid=ABC"));
        assert!(auth_path_matches(&paths, "/login%3bjsessionid=ABC"));
        assert!(!auth_path_matches(&paths, "/login/extra"));
    }

    fn coupling_config() -> crate::decoy::config::Coupling {
        crate::decoy::config::Coupling {
            enabled: true,
            engagement_ttl: Duration::from_secs(900),
            gravity: crate::decoy::config::Gravity {
                enabled: true,
                requests_per_second: 2.0,
                burst: 2.0,
                confirmed_requests_per_second: None,
                confirmed_burst: None,
                mutation_cost: 2.0,
                block_penalty: 2.0,
                exempt_static: true,
                tarpit_min_delay: Duration::ZERO,
                tarpit_max_delay: Duration::ZERO,
                tarpit_grace_requests: 0,
                tarpit_max_concurrent: 32,
            },
            sequence: crate::decoy::config::CouplingSequence {
                enabled: true,
                weight: 4.0,
                fast_ban: true,
                fast_ban_blocks: 4,
            },
            lock_admin_access: crate::decoy::config::AdminLockdown {
                enabled: true,
                scope: crate::decoy::config::AdminLockScope::Source,
                ttl: Duration::from_secs(1800),
            },
            oracle_degradation: crate::decoy::config::OracleDegradation::default(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn decoy_gravity_throttles_dynamic_origin_exempts_static_and_never_bans() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.ban.violations = 2;
        let coupling = coupling_config();
        let state = ProtectionState::new();
        let source = ip("203.0.113.10");

        // Admission seeds the tracked entry; unengaged sources bypass Gravity.
        assert_eq!(state.check_request(source, &cfg), Decision::Allow);
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        ));

        // Engage the source; initial burst = 2.0.
        let update = state.record_decoy_engagement(source, &cfg, &coupling, true);
        assert!(update.newly_engaged);
        assert!(update.log_admin_lock);

        // Consume burst = 2 on dynamic origin requests.
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        ));
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        ));

        // Third dynamic request is throttled with 429, while static GET/HEAD assets stay exempt.
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Throttled { .. }
        ));
        for static_path in [
            "/static/app.css",
            "/assets/bundle.js",
            "/images/logo.png",
            "/favicon.ico",
        ] {
            assert!(
                matches!(
                    state.check_decoy_gravity(
                        source,
                        &Method::GET,
                        static_path,
                        false,
                        &cfg,
                        &coupling
                    ),
                    GravityDecision::Allow
                ),
                "static GET should stay exempt: {static_path}"
            );
        }

        // Bypass attempts must NOT be exempted from Gravity.
        for (method, path, upgrade) in [
            (Method::POST, "/static/app.js", false),
            (Method::GET, "/static/app.js", true),
            (Method::GET, "/api/admin/../static/a.css", false),
            (Method::GET, "/api/admin%2f..%2fstatic%2fa.css", false),
            (Method::GET, "/admin;x=.css", false),
        ] {
            assert!(
                matches!(
                    state.check_decoy_gravity(source, &method, path, upgrade, &cfg, &coupling),
                    GravityDecision::Throttled { .. }
                ),
                "bypass attempt must stay throttled: {method} {path} upgrade={upgrade}"
            );
        }

        // Refreshing decoy engagement while active MUST NOT refill gravity_tokens.
        let refresh = state.record_decoy_engagement(source, &cfg, &coupling, true);
        assert!(!refresh.newly_engaged);
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Throttled { .. }
        ));

        // Repeated Gravity rejections MUST NOT trigger a hard IP ban.
        for _ in 0..10 {
            assert!(matches!(
                state.check_decoy_gravity(
                    source,
                    &Method::GET,
                    "/api/posts",
                    false,
                    &cfg,
                    &coupling
                ),
                GravityDecision::Throttled { .. }
            ));
        }
        assert!(state.check_banned(source, &cfg).is_none());

        // Detection mode reports Detected instead of Throttled.
        let mut detect = cfg.clone();
        detect.mode = crate::config::EnforcementMode::Detection;
        assert!(matches!(
            state.check_decoy_gravity(
                source,
                &Method::GET,
                "/api/posts",
                false,
                &detect,
                &coupling
            ),
            GravityDecision::Detected { .. }
        ));

        // Engagement expires cleanly after engagement_ttl.
        tokio::time::advance(Duration::from_secs(901)).await;
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn decoy_sequence_is_deduplicated_per_window_nat_safe_and_couples_with_attacks() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.sequence = SequenceConfig {
            enabled: true,
            action: BehaviorAction::Block,
            short_window: Duration::from_secs(600),
            long_window: Duration::from_secs(86400),
            half_life: Duration::from_secs(21600),
            threshold: 12.0,
            min_windows: 2,
            min_dimensions: 2,
            ban: Duration::from_secs(300),
        };
        let coupling = coupling_config();
        let state = ProtectionState::new();
        let source = ip("203.0.113.20");
        assert_eq!(state.check_request(source, &cfg), Decision::Allow);

        // Window 1: 50 decoy interactions record at most ONE DecoyEngagement event.
        let first = state.record_decoy_engagement(source, &cfg, &coupling, true);
        assert!(first.record_sequence);
        let outcome = state.observe_decoy_sequence(source, &cfg, coupling.sequence.weight);
        assert!(outcome.recorded);
        assert!(outcome.flag.is_none());
        for _ in 0..49 {
            let next = state.record_decoy_engagement(source, &cfg, &coupling, true);
            assert!(!next.record_sequence);
        }

        // Advance into window 2 (> 10m): decoy-only activity STILL cannot cross min_dimensions: 2.
        tokio::time::advance(Duration::from_secs(601)).await;
        let second = state.record_decoy_engagement(source, &cfg, &coupling, true);
        assert!(second.record_sequence);
        let outcome = state.observe_decoy_sequence(source, &cfg, coupling.sequence.weight);
        assert!(outcome.recorded);
        assert!(
            outcome.flag.is_none(),
            "decoy-only traffic must never ban under min_dimensions=2"
        );
        assert!(state.check_banned(source, &cfg).is_none());

        // Shared-NAT safety: a benign neighbor hitting 2 stray 404s stays below threshold=12
        // (score ~= 4.0 * decay + 4.0 + 2.0 ~= 9.9 < 12.0).
        for path in ["/missing-1", "/missing-2"] {
            let out = state.observe_response(source, path, StatusCode::NOT_FOUND, &cfg);
            assert!(out.sequence.is_none());
        }
        assert!(state.check_banned(source, &cfg).is_none());

        // Real attack pivot: WAF RuleBlock (+3.0 -> ~12.9 >= 12.0) crosses threshold and bans.
        let r1 = state.observe_sequence(
            source,
            &cfg,
            SequenceKind::RuleBlock,
            "/search",
            Some("sqli"),
        );
        let flag = r1
            .flag
            .expect("decoy + real attack across windows triggers sequence");
        assert!(flag.ban.is_some());
        assert_ne!(flag.kinds & SequenceKind::DecoyEngagement.bit(), 0);
        assert!(matches!(
            state.check_banned(source, &cfg),
            Some(Decision::Banned { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn decoy_fast_ban_bypasses_min_windows_for_tier2_only() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.sequence = SequenceConfig {
            enabled: true,
            action: BehaviorAction::Block,
            short_window: Duration::from_secs(600),
            long_window: Duration::from_secs(86400),
            half_life: Duration::from_secs(21600),
            threshold: 12.0,
            min_windows: 2,
            min_dimensions: 2,
            ban: Duration::from_secs(300),
        };
        let mut coupling = coupling_config();
        coupling.sequence.fast_ban = true;
        coupling.sequence.fast_ban_blocks = 3;
        let state = ProtectionState::new();

        // Tier-1 (Beacon, cors_immune=false) must NOT fast-ban inside Window 1.
        let tier1 = ip("203.0.113.31");
        assert_eq!(state.check_request(tier1, &cfg), Decision::Allow);
        state.record_decoy_engagement(tier1, &cfg, &coupling, false);
        state.observe_decoy_sequence(tier1, &cfg, coupling.sequence.weight);
        for _ in 0..5 {
            let out = state.observe_sequence_with_coupling(
                tier1,
                &cfg,
                Some(&coupling),
                SequenceKind::RuleBlock,
                "/exec",
                Some("command-injection"),
            );
            assert!(out.flag.is_none(), "Tier-1 must still wait for min_windows");
            assert_eq!(out.decoy_origin_blocks, 0);
        }

        // Tier-2 (cors_immune=true) fast-bans on the 3rd origin RuleBlock in Window 1.
        let tier2 = ip("203.0.113.32");
        assert_eq!(state.check_request(tier2, &cfg), Decision::Allow);
        state.record_decoy_engagement(tier2, &cfg, &coupling, true);
        state.observe_decoy_sequence(tier2, &cfg, coupling.sequence.weight);
        for expected in 1..=2 {
            let out = state.observe_sequence_with_coupling(
                tier2,
                &cfg,
                Some(&coupling),
                SequenceKind::RuleBlock,
                "/exec",
                Some("command-injection"),
            );
            assert!(out.flag.is_none());
            assert_eq!(out.decoy_origin_blocks, expected);
        }
        let third = state.observe_sequence_with_coupling(
            tier2,
            &cfg,
            Some(&coupling),
            SequenceKind::RuleBlock,
            "/exec",
            Some("command-injection"),
        );
        assert_eq!(third.decoy_origin_blocks, 3);
        let flag = third.flag.expect("Tier-2 fast-ban inside window 1");
        assert!(flag.fast_track);
        assert_eq!(flag.windows, 1);
        assert!(flag.ban.is_some());
        assert!(matches!(
            state.check_banned(tier2, &cfg),
            Some(Decision::Banned { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn two_tier_gravity_tightens_for_tier2_charges_mutations_and_penalizes_blocks() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        let mut coupling = coupling_config();
        coupling.gravity.requests_per_second = 2.0;
        coupling.gravity.burst = 4.0;
        coupling.gravity.confirmed_requests_per_second = Some(0.2);
        coupling.gravity.confirmed_burst = Some(2.0);
        coupling.gravity.mutation_cost = 2.0;
        coupling.gravity.block_penalty = 2.0;

        let state = ProtectionState::new();
        let source = ip("203.0.113.33");
        assert_eq!(state.check_request(source, &cfg), Decision::Allow);

        // Tier-1 allows 4 GETs, then throttles at 2.0 rps.
        state.record_decoy_engagement(source, &cfg, &coupling, false);
        for _ in 0..4 {
            assert!(matches!(
                state.check_decoy_gravity(
                    source,
                    &Method::GET,
                    "/api/items",
                    false,
                    &cfg,
                    &coupling
                ),
                GravityDecision::Allow
            ));
        }
        assert!(matches!(
            state.check_decoy_gravity(source, &Method::GET, "/api/items", false, &cfg, &coupling),
            GravityDecision::Throttled { limit_rps, .. } if (limit_rps - 2.0).abs() < 1e-6
        ));

        // Fresh Tier-2 source starts with confirmed_burst=2.0; 1 POST pays mutation_cost=2.0.
        let tier2 = ip("203.0.113.34");
        assert_eq!(state.check_request(tier2, &cfg), Decision::Allow);
        state.record_decoy_engagement(tier2, &cfg, &coupling, true);
        assert!(matches!(
            state.check_decoy_gravity(tier2, &Method::POST, "/exec", false, &cfg, &coupling),
            GravityDecision::Allow
        ));
        assert!(matches!(
            state.check_decoy_gravity(tier2, &Method::GET, "/exec", false, &cfg, &coupling),
            GravityDecision::Throttled { limit_rps, retry_after, .. }
                if (limit_rps - 0.2).abs() < 1e-6 && retry_after >= Duration::from_secs(4)
        ));

        // Block penalty drains an active bucket into negative debt.
        let penalized = ip("203.0.113.35");
        assert_eq!(state.check_request(penalized, &cfg), Decision::Allow);
        state.record_decoy_engagement(penalized, &cfg, &coupling, true);
        state.penalize_decoy_gravity(penalized, &cfg, &coupling);
        assert!(matches!(
            state.check_decoy_gravity(penalized, &Method::GET, "/exec", false, &cfg, &coupling),
            GravityDecision::Throttled { .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn probing_detects_distinct_evasion_probes_and_ignores_identical_retries() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.probing = crate::config::ProbingConfig {
            enabled: true,
            action: BehaviorAction::Block,
            window: Duration::from_secs(120),
            min_blocks: 4,
            min_rules: 2,
            ban: Duration::from_secs(120),
        };
        let state = ProtectionState::new();

        // Identical retries on the same rule/payload never trigger probing.
        let retry_src = ip("203.0.113.41");
        assert_eq!(state.check_request(retry_src, &cfg), Decision::Allow);
        for _ in 0..20 {
            assert!(
                state
                    .observe_probing(retry_src, &cfg, "/post", "xss/event-handlers", 0x1234)
                    .is_none()
            );
        }

        // Distinct payloads across 2 rules trigger probing on the 4th probe.
        let fuzzer = ip("203.0.113.42");
        assert_eq!(state.check_request(fuzzer, &cfg), Decision::Allow);
        for i in 0..3u64 {
            let rule = if i % 2 == 0 {
                "command-injection/shell-metacharacters"
            } else {
                "command-injection/shell-utilities"
            };
            assert!(
                state
                    .observe_probing(fuzzer, &cfg, "/exec", rule, 100 + i)
                    .is_none()
            );
        }
        let flag = state
            .observe_probing(
                fuzzer,
                &cfg,
                "/exec",
                "command-injection/shell-utilities",
                999,
            )
            .expect("probing ban");
        assert!(flag.ban.is_some());
        assert!(flag.distinct_rules >= 2);
        assert!(matches!(
            state.check_banned(fuzzer, &cfg),
            Some(Decision::Banned { .. })
        ));

        // Single-rule regex boundary mapping triggers at 2 * min_blocks = 8 distinct payloads.
        let single_rule = ip("203.0.113.43");
        assert_eq!(state.check_request(single_rule, &cfg), Decision::Allow);
        let mut triggered = false;
        for i in 0..10u64 {
            if let Some(flag) =
                state.observe_probing(single_rule, &cfg, "/xss", "xss/event-handlers", 5000 + i)
            {
                assert!(flag.ban.is_some());
                triggered = true;
                break;
            }
        }
        assert!(
            triggered,
            "single-rule distinct fuzzing must trigger probing"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn wire_ban_retry_after_obfuscates_and_probe_extension_is_capped() {
        let mut cfg = config();
        cfg.ban.violations = 1;
        cfg.ban.duration = Duration::from_secs(300);
        cfg.ban.max_duration = Duration::from_secs(330);
        cfg.ban.obfuscate_retry_after = true;
        cfg.ban.retry_after_min = Duration::from_secs(30);
        cfg.ban.retry_after_max = Duration::from_secs(90);
        cfg.ban.probe_extension = Duration::from_secs(20);
        let state = ProtectionState::new();
        let src = ip("203.0.113.50");

        // Trigger a 300s ban.
        assert_eq!(state.check_request(src, &cfg), Decision::Allow);
        assert_eq!(state.check_request(src, &cfg), Decision::Allow);
        let ban = state.check_request(src, &cfg);
        assert!(matches!(
            ban,
            Decision::Banned { retry_after } if retry_after == Duration::from_secs(300)
        ));

        // Wire Retry-After is decoupled into [30s, 90s], never leaking 300s.
        let wire = state.wire_ban_retry_after(src, &cfg, Duration::from_secs(300));
        assert!(
            wire >= Duration::from_secs(30) && wire <= Duration::from_secs(90),
            "wire retry_after out of obfuscated bounds: {wire:?}"
        );

        // Polling within the 30s cooldown does NOT extend the ban.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(
            state.check_request(src, &cfg),
            Decision::Banned { retry_after } if retry_after == Duration::from_secs(290)
        ));

        // Polling after >= 30s extends by probe_extension (+20s -> 290s remaining).
        tokio::time::advance(Duration::from_secs(21)).await;
        assert!(matches!(
            state.check_request(src, &cfg),
            Decision::Banned { retry_after } if retry_after == Duration::from_secs(289)
        ));

        // Repeated polling after cooldown is strictly capped at ban_started + max_duration (330s).
        tokio::time::advance(Duration::from_secs(31)).await;
        assert!(matches!(
            state.check_request(src, &cfg),
            Decision::Banned { retry_after } if retry_after == Duration::from_secs(268)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn under_fire_bans_distributed_offenders_without_touching_other_routes() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.under_fire = crate::config::UnderFireConfig {
            enabled: true,
            action: BehaviorAction::Block,
            window: Duration::from_secs(60),
            min_blocks: 4,
            min_sources: 2,
            ban: Duration::from_secs(120),
        };
        let state = ProtectionState::new();
        let ip1 = ip("203.0.113.61");
        let ip2 = ip("203.0.113.62");
        let ip3 = ip("203.0.113.63");
        let ip4 = ip("203.0.113.64");
        for addr in [ip1, ip2, ip3, ip4] {
            assert_eq!(state.check_request(addr, &cfg), Decision::Allow);
        }

        // First 3 blocks across 2 IPs stay below min_blocks=4.
        assert!(state.observe_under_fire(ip1, &cfg, "/exec").is_none());
        assert!(state.observe_under_fire(ip1, &cfg, "/exec").is_none());
        assert!(state.observe_under_fire(ip2, &cfg, "/exec").is_none());

        // 4th block crosses min_blocks=4 across 2 sources -> Under-Fire activates!
        let flag = state
            .observe_under_fire(ip2, &cfg, "/exec")
            .expect("under-fire trigger");
        assert!(flag.newly_triggered);
        assert!(flag.ban.is_some());

        // A brand-new 3rd IP triggering a SINGLE RuleBlock on /exec is immediately banned.
        let third = state
            .observe_under_fire(ip3, &cfg, "/exec")
            .expect("under-fire active");
        assert!(!third.newly_triggered);
        assert!(third.ban.is_some());
        assert!(matches!(
            state.check_banned(ip3, &cfg),
            Some(Decision::Banned { .. })
        ));

        // A 4th IP hitting a different path /other is unaffected.
        assert!(state.observe_under_fire(ip4, &cfg, "/other").is_none());
        assert!(state.check_banned(ip4, &cfg).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn probing_confirmed_tracks_origin_blocks_across_windows_until_ttl() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.probing = crate::config::ProbingConfig {
            enabled: true,
            action: BehaviorAction::Log,
            window: Duration::from_secs(120),
            min_blocks: 2,
            min_rules: 1,
            ban: Duration::from_secs(120),
        };
        cfg.behavior.under_fire = crate::config::UnderFireConfig {
            enabled: true,
            action: BehaviorAction::Log,
            window: Duration::from_secs(60),
            min_blocks: 2,
            min_sources: 2,
            ban: Duration::from_secs(120),
        };

        let state = ProtectionState::new();
        let src = ip("203.0.113.70");
        let peer = ip("203.0.113.71");
        assert_eq!(state.check_request(src, &cfg), Decision::Allow);
        assert_eq!(state.check_request(peer, &cfg), Decision::Allow);
        assert_eq!(state.probing_origin_blocks(src, &cfg), 0);

        // First distinct probe stays below min_blocks=2.
        assert!(
            state
                .observe_probing(src, &cfg, "/exec", "cmdi/a", 101)
                .is_none()
        );
        assert_eq!(state.probing_origin_blocks(src, &cfg), 0);

        // Second distinct probe triggers probing -> confirmed_origin_blocks == 1.
        let flag = state
            .observe_probing(src, &cfg, "/exec", "cmdi/a", 102)
            .expect("probing threshold reached");
        assert!(flag.ban.is_none());
        assert_eq!(state.probing_origin_blocks(src, &cfg), 1);

        // A third probe in the same window increments confirmed_origin_blocks to 2
        // without double-counting when under_fire also runs on the same request.
        assert!(
            state
                .observe_probing(src, &cfg, "/exec", "cmdi/b", 103)
                .is_none()
        );
        assert!(state.observe_under_fire(peer, &cfg, "/exec").is_none());
        let uf = state
            .observe_under_fire(src, &cfg, "/exec")
            .expect("under-fire triggers across 2 sources");
        assert!(uf.newly_triggered);
        assert_eq!(state.probing_origin_blocks(src, &cfg), 2);

        // Rolling past probing.window (120s) keeps confirmed_origin_blocks alive
        // within the 15m confirmation TTL.
        tokio::time::advance(Duration::from_secs(125)).await;
        assert_eq!(state.probing_origin_blocks(src, &cfg), 2);
        assert!(
            state
                .observe_probing(src, &cfg, "/exec", "cmdi/c", 104)
                .is_none()
        );
        assert_eq!(state.probing_origin_blocks(src, &cfg), 3);

        // Allowlisted and disabled protection always return 0.
        let mut allowlisted = cfg.clone();
        allowlisted.allowlist = vec!["203.0.113.0/24".parse().unwrap()];
        assert_eq!(state.probing_origin_blocks(src, &allowlisted), 0);
        let mut disabled = cfg.clone();
        disabled.enabled = false;
        assert_eq!(state.probing_origin_blocks(src, &disabled), 0);

        // Advancing past confirmation TTL (max(window, ban, 900s)) clears it.
        tokio::time::advance(Duration::from_secs(905)).await;
        assert_eq!(state.probing_origin_blocks(src, &cfg), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn tainted_session_fast_bans_rotating_ips_after_threshold_and_ignores_clean_requests() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        cfg.behavior.enabled = true;
        cfg.behavior.session = crate::config::SessionConfig {
            enabled: true,
            cookies: vec!["PHPSESSID".to_owned()],
            baseline_min_observations: 2,
            baseline_ttl: Duration::from_secs(3600),
            max_tracked: 100,
            taint_ttl: Duration::from_secs(900),
            taint_fast_ban_blocks: 3,
            track_bearer: true,
            propagate_decoy_coupling: true,
            retroactive_taint_window: Duration::from_secs(300),
        };
        cfg.behavior.sequence.action = BehaviorAction::Block;
        cfg.behavior.sequence.ban = Duration::from_secs(180);

        let state = ProtectionState::new();
        let ip1 = ip("203.0.113.10");
        let ip2 = ip("203.0.113.11");
        let ip3 = ip("203.0.113.12");
        let ip4 = ip("203.0.113.13");
        let ip5 = ip("203.0.113.14");
        for addr in [ip1, ip2, ip3, ip4, ip5] {
            assert_eq!(state.check_request(addr, &cfg), Decision::Allow);
        }
        let cookies = vec![(Cow::Borrowed("PHPSESSID"), Cow::Borrowed("shared-sess-1"))];

        // Untainted session returns (0, None) on blocks.
        let (cnt, flag) =
            state.observe_tainted_session_block("app.test", &cookies, None, ip1, &cfg);
        assert_eq!(cnt, 0);
        assert!(flag.is_none());

        // IP1 taints the session.
        state.taint_session("app.test", &cookies, None, ip1, &cfg, false);

        // Rotating IPs (.11, .12) accumulate blocks 1 and 2 without banning yet.
        let (c1, f1) = state.observe_tainted_session_block("app.test", &cookies, None, ip2, &cfg);
        assert_eq!(c1, 1);
        assert!(f1.is_none());
        let (c2, f2) = state.observe_tainted_session_block("app.test", &cookies, None, ip3, &cfg);
        assert_eq!(c2, 2);
        assert!(f2.is_none());

        // 3rd block from a new IP (.13) crosses taint_fast_ban_blocks=3 -> immediate fast-ban!
        let (c3, f3) = state.observe_tainted_session_block("app.test", &cookies, None, ip4, &cfg);
        assert_eq!(c3, 3);
        let flag = f3.expect("tainted session fast-ban");
        assert!(flag.cross_ip);
        assert!(flag.ban.is_some());
        assert!(matches!(
            state.check_banned(ip4, &cfg),
            Some(Decision::Banned { .. })
        ));

        // Every subsequent rotated IP (.14) hitting a single RuleBlock is also immediately banned.
        let (c4, f4) = state.observe_tainted_session_block("app.test", &cookies, None, ip5, &cfg);
        assert_eq!(c4, 4);
        assert!(f4.and_then(|f| f.ban).is_some());
        assert!(matches!(
            state.check_banned(ip5, &cfg),
            Some(Decision::Banned { .. })
        ));

        // Detection mode logs flag without applying a ban.
        let mut detect = cfg.clone();
        detect.mode = crate::config::EnforcementMode::Detection;
        let ip6 = ip("203.0.113.15");
        assert_eq!(state.check_request(ip6, &detect), Decision::Allow);
        let (c5, f5) =
            state.observe_tainted_session_block("app.test", &cookies, None, ip6, &detect);
        assert_eq!(c5, 5);
        assert!(f5.is_some());
        assert!(f5.unwrap().ban.is_none());
        assert!(state.check_banned(ip6, &detect).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn enumeration_cannot_be_diluted_by_repeating_one_benign_path() {
        let mut cfg = config();
        cfg.behavior = behavior_config();
        cfg.behavior.min_requests = 10;
        cfg.behavior.enumeration.distinct_paths = 5;
        cfg.behavior.enumeration.not_found_ratio = 0.5;
        let state = behavior_state(&cfg);
        let client = ip("10.0.0.1");

        // Repeat a single benign 200 path 30 times to drive raw 404/requests << 0.5.
        for _ in 0..30 {
            let outcome = state.observe_response(client, "/article", StatusCode::OK, &cfg);
            assert!(outcome.source.is_none());
        }
        // Now probe distinct missing paths; repeating one benign page must not
        // prevent enumeration from triggering once distinct_paths is crossed.
        let mut flagged = false;
        for i in 0..10 {
            let outcome =
                state.observe_response(client, &format!("/probe-{i}"), StatusCode::NOT_FOUND, &cfg);
            if outcome
                .source
                .is_some_and(|flag| flag.signal == BehaviorSignal::Enumeration)
            {
                flagged = true;
                break;
            }
        }
        assert!(
            flagged,
            "repeating one benign 200 path must not dilute enumeration detection"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn static_asset_path_obfuscation_does_not_bypass_behavior_observation() {
        let mut cfg = config();
        cfg.behavior = behavior_config();
        let state = behavior_state(&cfg);
        let client = ip("10.0.0.1");

        for obfuscated in [
            "/assets/..%2fadmin-a",
            "/assets/..%2fadmin-b",
            "/secret;x=.css",
            "/%2e%2e/missing.js;v=1",
        ] {
            let outcome = state.observe_response(client, obfuscated, StatusCode::NOT_FOUND, &cfg);
            assert!(
                outcome.observed_not_found,
                "obfuscated static-looking path must count as non-static 404: {obfuscated}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn decoy_coupling_origin_blocks_still_count_when_behavior_is_disabled() {
        let mut cfg = config();
        cfg.behavior.enabled = false;
        let coupling = crate::decoy::config::Coupling {
            enabled: true,
            ..crate::decoy::config::Coupling::default()
        };
        let state = ProtectionState::new();
        let client = ip("198.51.100.42");
        assert_eq!(state.check_request(client, &cfg), Decision::Allow);
        state.record_decoy_engagement(client, &cfg, &coupling, true);

        let first = state.observe_sequence_with_coupling(
            client,
            &cfg,
            Some(&coupling),
            SequenceKind::RuleBlock,
            "/search",
            Some("sql-injection"),
        );
        let second = state.observe_sequence_with_coupling(
            client,
            &cfg,
            Some(&coupling),
            SequenceKind::RuleBlock,
            "/search",
            Some("sql-injection"),
        );
        assert_eq!(
            first.decoy_origin_blocks, 1,
            "Tier-2 origin blocks must increment even when protection.behavior.enabled is false"
        );
        assert_eq!(second.decoy_origin_blocks, 2);
        assert!(!first.recorded);
        assert!(first.flag.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn gravity_tarpit_bounds_concurrency_absorbs_grace_and_releases_on_drop() {
        let mut cfg = config();
        cfg.requests_per_second = 100.0;
        cfg.burst = 100.0;
        let mut coupling = coupling_config();
        coupling.gravity.requests_per_second = 0.2;
        coupling.gravity.burst = 1.0;
        coupling.gravity.confirmed_requests_per_second = Some(0.2);
        coupling.gravity.confirmed_burst = Some(1.0);
        coupling.gravity.tarpit_min_delay = Duration::from_millis(250);
        coupling.gravity.tarpit_max_delay = Duration::from_millis(1200);
        coupling.gravity.tarpit_grace_requests = 0;
        coupling.gravity.tarpit_max_concurrent = 2;

        let state = ProtectionState::new();
        let ip1 = ip("203.0.113.60");
        let ip2 = ip("203.0.113.61");
        let ip3 = ip("203.0.113.62");
        for addr in [ip1, ip2, ip3] {
            assert_eq!(state.check_request(addr, &cfg), Decision::Allow);
            state.record_decoy_engagement(addr, &cfg, &coupling, true);
            assert!(matches!(
                state.check_decoy_gravity(addr, &Method::GET, "/api/data", false, &cfg, &coupling),
                GravityDecision::Allow
            ));
        }

        // Fail-closed mode (grace = 0): returns Throttled with bounded tarpit delay.
        let g1 =
            match state.check_decoy_gravity(ip1, &Method::GET, "/api/data", false, &cfg, &coupling)
            {
                GravityDecision::Throttled {
                    tarpit: Some((delay, guard)),
                    ..
                } => {
                    assert!(
                        (Duration::from_millis(250)..=Duration::from_millis(1200)).contains(&delay),
                        "delay out of bounds: {delay:?}"
                    );
                    guard
                }
                other => panic!("expected Throttled with tarpit, got {other:?}"),
            };
        let g2 =
            match state.check_decoy_gravity(ip1, &Method::GET, "/api/data", false, &cfg, &coupling)
            {
                GravityDecision::Throttled {
                    tarpit: Some((_, guard)),
                    ..
                } => guard,
                other => panic!("expected 2nd Throttled with tarpit, got {other:?}"),
            };
        assert_eq!(state.tarpit_active_count(), 2);

        // Saturated global cap (2) and per-source cap (2) both fall back immediately to tarpit: None.
        assert!(matches!(
            state.check_decoy_gravity(ip1, &Method::GET, "/api/data", false, &cfg, &coupling),
            GravityDecision::Throttled { tarpit: None, .. }
        ));
        assert!(matches!(
            state.check_decoy_gravity(ip2, &Method::GET, "/api/data", false, &cfg, &coupling),
            GravityDecision::Throttled { tarpit: None, .. }
        ));

        // Dropping guards releases both global and per-source slots cleanly.
        drop((g1, g2));
        assert_eq!(state.tarpit_active_count(), 0);

        // Soft-delay grace mode (grace = 2): absorbs first 2 over-budget requests, then 429.
        coupling.gravity.tarpit_grace_requests = 2;
        for expected_grace in 1u8..=2u8 {
            match state.check_decoy_gravity(ip2, &Method::GET, "/api/data", false, &cfg, &coupling)
            {
                GravityDecision::TarpitAllow {
                    delay,
                    guard,
                    grace_used,
                    ..
                } => {
                    assert_eq!(grace_used, expected_grace);
                    assert!(
                        (Duration::from_millis(250)..=Duration::from_millis(1200)).contains(&delay)
                    );
                    drop(guard);
                }
                other => panic!("expected TarpitAllow #{expected_grace}, got {other:?}"),
            }
        }
        assert!(matches!(
            state.check_decoy_gravity(ip2, &Method::GET, "/api/data", false, &cfg, &coupling),
            GravityDecision::Throttled { .. }
        ));
        assert_eq!(state.tarpit_active_count(), 0);

        // After tokens refill and a normal Allow succeeds, grace counter resets.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(matches!(
            state.check_decoy_gravity(ip2, &Method::GET, "/api/data", false, &cfg, &coupling),
            GravityDecision::Allow
        ));
        assert!(matches!(
            state.check_decoy_gravity(ip2, &Method::GET, "/api/data", false, &cfg, &coupling),
            GravityDecision::TarpitAllow { grace_used: 1, .. }
        ));
        assert_eq!(state.tarpit_active_count(), 0);
    }

    #[test]
    fn trusted_proxy_peer_is_exempt_from_per_ip_connection_cap_but_not_global() {
        let state = Arc::new(ProtectionState::new());
        let mut cfg = config();
        cfg.max_connections_per_ip = 2;
        cfg.max_connections = 4;
        let proxy_ip: IpAddr = "172.21.0.1".parse().unwrap();
        let direct_ip: IpAddr = "203.0.113.5".parse().unwrap();

        let g1 = state
            .try_acquire_connection_for_peer(proxy_ip, &cfg, true)
            .expect("slot 1");
        let g2 = state
            .try_acquire_connection_for_peer(proxy_ip, &cfg, true)
            .expect("slot 2");
        let g3 = state
            .try_acquire_connection_for_peer(proxy_ip, &cfg, true)
            .expect("trusted proxy exceeds per-ip cap");
        let g4 = state
            .try_acquire_connection_for_peer(proxy_ip, &cfg, true)
            .expect("slot 4 (global cap)");
        assert!(
            state
                .try_acquire_connection_for_peer(proxy_ip, &cfg, true)
                .is_none(),
            "global max_connections must still cap trusted proxy"
        );
        drop((g1, g2, g3, g4));

        let d1 = state
            .try_acquire_connection_for_peer(direct_ip, &cfg, false)
            .expect("direct 1");
        let d2 = state
            .try_acquire_connection_for_peer(direct_ip, &cfg, false)
            .expect("direct 2");
        assert!(
            state
                .try_acquire_connection_for_peer(direct_ip, &cfg, false)
                .is_none(),
            "untrusted direct peer must remain capped at max_connections_per_ip"
        );
        drop((d1, d2));
    }

    #[test]
    fn spa_assets_and_framework_prefetches_do_not_trigger_scraping_while_soft_404_triggers_enumeration()
     {
        for static_path in [
            "/_nuxt/entry.abc123.js",
            "/_ipx/w_640/images/hero.jpg",
            "/_app/immutable/entry/start.js",
            "/_astro/index.1234.css",
            "/_build/app.js",
            "/_next/image",
            "/assets/core.wasm",
            "/assets/app.js.gz",
            "/site.webmanifest",
        ] {
            assert!(
                all_path_forms_static(static_path),
                "expected {static_path} to be classified as static asset"
            );
        }
        for archive_path in ["/backup.tar.gz", "/db.sql.gz", "/export.br"] {
            assert!(
                !all_path_forms_static(archive_path),
                "archive discovery path {archive_path} must NOT be exempted as a static asset"
            );
        }

        let mut prefetch_hdrs = HeaderMap::new();
        prefetch_hdrs.insert("next-router-prefetch", "1".parse().unwrap());
        assert!(is_framework_prefetch(
            &Method::GET,
            "/products/42",
            &prefetch_hdrs
        ));
        assert!(!is_framework_prefetch(
            &Method::POST,
            "/products/42",
            &prefetch_hdrs
        ));
        assert!(is_framework_prefetch(
            &Method::GET,
            "/_next/data/build-1/about.json",
            &HeaderMap::new()
        ));
        assert!(is_framework_prefetch(
            &Method::GET,
            "/blog/post-1/__data.json",
            &HeaderMap::new()
        ));
        assert!(is_framework_prefetch(
            &Method::GET,
            "/blog/post-1/_payload.json",
            &HeaderMap::new()
        ));

        let state = ProtectionState::new();
        let mut cfg = config();
        cfg.behavior.enabled = true;
        cfg.behavior.min_requests = 5;
        cfg.behavior.scraping.enabled = true;
        cfg.behavior.scraping.min_requests = 5;
        cfg.behavior.scraping.distinct_paths = 5;
        cfg.behavior.scraping.action = BehaviorAction::Block;
        cfg.behavior.enumeration.enabled = true;
        cfg.behavior.enumeration.distinct_paths = 5;
        cfg.behavior.enumeration.not_found_ratio = 0.5;
        cfg.behavior.enumeration.detect_spa_soft_404 = true;
        cfg.behavior.enumeration.action = BehaviorAction::Block;

        let browser_ip: IpAddr = "203.0.113.21".parse().unwrap();
        assert_eq!(state.check_request(browser_ip, &cfg), Decision::Allow);
        for i in 0..10 {
            let outcome = state.observe_response_with_context(
                browser_ip,
                &format!("/products/{i}"),
                StatusCode::OK,
                &cfg,
                false,
                true,
            );
            assert!(
                outcome.source.is_none(),
                "framework prefetch must not flag scraping"
            );
        }

        let scanner_ip: IpAddr = "203.0.113.22".parse().unwrap();
        assert_eq!(state.check_request(scanner_ip, &cfg), Decision::Allow);
        let mut flagged = false;
        for i in 0..8 {
            let outcome = state.observe_response_with_context(
                scanner_ip,
                &format!("/nonexistent-{i}"),
                StatusCode::OK,
                &cfg,
                true,
                false,
            );
            if let Some(flag) = outcome.source {
                assert_eq!(flag.signal, BehaviorSignal::Enumeration);
                assert!(flag.ban.is_some());
                flagged = true;
                break;
            }
        }
        assert!(
            flagged,
            "SPA 200 text/html soft-404 sweep must trigger behavior.enumeration"
        );
    }

    #[test]
    fn confirmed_attacker_for_dlp_gates_on_cors_immune_probing_taint_and_allowlist() {
        let state = ProtectionState::new();
        let mut cfg = config();
        cfg.behavior.enabled = true;
        cfg.behavior.session.enabled = true;
        cfg.behavior.session.track_bearer = true;
        cfg.behavior.session.propagate_decoy_coupling = true;
        cfg.behavior.session.taint_ttl = Duration::from_secs(60);
        cfg.behavior.probing.enabled = true;
        cfg.behavior.probing.min_blocks = 2;
        cfg.behavior.probing.min_rules = 2;
        cfg.behavior.probing.action = BehaviorAction::Log;
        let coupling = crate::decoy::config::Coupling::default();

        let clean: IpAddr = "198.51.100.10".parse().unwrap();
        let tier1: IpAddr = "198.51.100.20".parse().unwrap();
        let tier2: IpAddr = "203.0.113.14".parse().unwrap();
        let rotated: IpAddr = "203.0.113.38".parse().unwrap();
        let prober: IpAddr = "203.0.113.99".parse().unwrap();
        let bearer = "eyJhbGciOiJSUzI1NiJ9.attacker_token.sig123456";

        for ip in [clean, tier1, tier2, rotated, prober] {
            assert_eq!(state.check_request(ip, &cfg), Decision::Allow);
        }

        // Clean client is never confirmed.
        assert!(!state.is_confirmed_attacker_for_dlp(
            clean,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            true,
            true
        ));

        // Tier-1 passive decoy GET (`cors_immune = false`) does NOT qualify (shared-NAT safe).
        state.record_decoy_engagement(tier1, &cfg, &coupling, false);
        assert!(!state.is_confirmed_attacker_for_dlp(
            tier1,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            true,
            true
        ));

        // Tier-2 CORS-immune decoy engagement qualifies when decoys are active, not when disabled.
        state.record_decoy_engagement(tier2, &cfg, &coupling, true);
        assert!(state.is_confirmed_attacker_for_dlp(
            tier2,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            true,
            true
        ));
        assert!(!state.is_confirmed_attacker_for_dlp(
            tier2,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            false,
            true
        ));

        // Allowlisted source is never confirmed even when engaged.
        let mut allowlisted = cfg.clone();
        allowlisted.allowlist = vec!["203.0.113.14/32".parse().unwrap()];
        assert!(!state.is_confirmed_attacker_for_dlp(
            tier2,
            "shop.test",
            &[],
            None,
            &allowlisted,
            &coupling,
            true,
            true
        ));

        // Binding the Bearer token from engaged IP allows fresh rotated IP to qualify immediately.
        assert!(
            state
                .bind_engaged_ip_session_taint("shop.test", &[], Some(bearer), tier2, &cfg)
                .is_some()
        );
        assert!(state.is_confirmed_attacker_for_dlp(
            rotated,
            "shop.test",
            &[],
            Some(bearer),
            &cfg,
            &coupling,
            true,
            false
        ));

        // Iterative probing confirmation qualifies when `include_probing = true` and not when `false`.
        state.observe_probing(prober, &cfg, "/api/search", "sqli/union", 1);
        state.observe_probing(prober, &cfg, "/api/search", "xss/script", 2);
        assert!(state.probing_origin_blocks(prober, &cfg) >= 1);
        assert!(state.is_confirmed_attacker_for_dlp(
            prober,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            false,
            true
        ));
        assert!(!state.is_confirmed_attacker_for_dlp(
            prober,
            "shop.test",
            &[],
            None,
            &cfg,
            &coupling,
            false,
            false
        ));
    }

    #[test]
    fn retroactive_session_taint_bounds_to_4_respects_window_and_allowlist() {
        let state = ProtectionState::new();
        let mut cfg = config();
        cfg.behavior.enabled = true;
        cfg.behavior.session.enabled = true;
        cfg.behavior.session.track_bearer = true;
        cfg.behavior.session.taint_ttl = Duration::from_secs(600);
        cfg.behavior.session.retroactive_taint_window = Duration::from_secs(120);
        let coupling = crate::decoy::config::Coupling::default();

        let ip1: IpAddr = "203.0.113.18".parse().unwrap();
        let ip2: IpAddr = "203.0.113.22".parse().unwrap();
        assert_eq!(state.check_request(ip1, &cfg), Decision::Allow);
        assert_eq!(state.check_request(ip2, &cfg), Decision::Allow);

        let t0 = Instant::now();
        // Record 5 distinct Bearer tokens from ip1; the oldest (tok0) must be evicted (cap = 4).
        let tokens: Vec<String> = (0..5)
            .map(|i| format!("eyJhbGciOiJSUzI1NiJ9.payload_{i}.signature00000{i}"))
            .collect();
        for (i, tok) in tokens.iter().enumerate() {
            state.record_recent_session_at(
                ip1,
                "shop.test",
                &[],
                Some(tok.as_str()),
                &cfg,
                t0 + Duration::from_secs(i as u64 * 10),
            );
        }

        // At t0 + 135s, tok1 (at t0+10s, age 125s > 120s) is expired, while tok2/3/4 remain live.
        let tainted =
            state.taint_recent_sessions_at(ip1, &cfg, false, t0 + Duration::from_secs(135));
        assert_eq!(
            tainted.len(),
            3,
            "only unexpired recent sessions within cap=4 must be tainted"
        );

        // Fresh rotated IP ip2 presenting tok4 is immediately confirmed for email DLP, while evicted tok0 / expired tok1 stay clean.
        assert!(!state.is_confirmed_attacker_for_dlp(
            ip2,
            "shop.test",
            &[],
            Some(tokens[0].as_str()),
            &cfg,
            &coupling,
            false,
            true,
        ));
        assert!(!state.is_confirmed_attacker_for_dlp(
            ip2,
            "shop.test",
            &[],
            Some(tokens[1].as_str()),
            &cfg,
            &coupling,
            false,
            true,
        ));
        for tok in &tokens[2..=4] {
            assert!(state.is_confirmed_attacker_for_dlp(
                ip2,
                "shop.test",
                &[],
                Some(tok.as_str()),
                &cfg,
                &coupling,
                false,
                true,
            ));
        }

        // Allowlisted IP and `retroactive_taint_window: 0s` are strictly skipped.
        let ip3: IpAddr = "203.0.113.30".parse().unwrap();
        assert_eq!(state.check_request(ip3, &cfg), Decision::Allow);
        let mut disabled = cfg.clone();
        disabled.behavior.session.retroactive_taint_window = Duration::ZERO;
        state.record_recent_session_at(ip3, "shop.test", &[], Some(&tokens[0]), &disabled, t0);
        assert!(
            state
                .taint_recent_sessions_at(ip3, &disabled, true, t0)
                .is_empty()
        );
    }
}
