use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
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

mod session;
use session::{SessionEvidence, SessionTracker};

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
/// Constant synthetic path passed to `SequenceEntry` for decoy engagement so
/// varying trail cursors or query strings never add `SEQUENCE_VARIANT_WEIGHT`.
const DECOY_SEQUENCE_PATH: &str = "/__decoy/engagement";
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

/// Origin-only Asymmetric Gravity decision for an actively engaged source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GravityDecision {
    Allow,
    Throttled {
        retry_after: Duration,
        log: Option<ThrottleReport>,
    },
    Detected {
        retry_after: Duration,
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
        }
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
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
    pub kinds: u8,
    pub windows: u32,
    pub action: BehaviorAction,
    pub ban: Option<Duration>,
}

#[derive(Debug, Default)]
pub struct SequenceOutcome {
    pub recorded: bool,
    pub flag: Option<SequenceFlag>,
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
    sessions: SessionTracker,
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
                existing.cors_immune |= cors_immune;
                existing
            }
            _ => {
                update.newly_engaged = true;
                entry.decoy_coupling.insert(DecoyCouplingEntry {
                    engaged_at: now,
                    engaged_until: expires,
                    cors_immune,
                    gravity_tokens: coupling.gravity.burst,
                    gravity_last_refill: now,
                    gravity_log_at: None,
                    gravity_log_suppressed: 0,
                    sequence_window_start: None,
                    last_admin_lock_log: None,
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

    /// Check the origin-only Asymmetric Gravity token bucket for an engaged
    /// source. Decoy-owned routes never call this check, and rejections never
    /// increment hard rate-limit ban violations.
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
        let elapsed = now
            .saturating_duration_since(state.gravity_last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            state.gravity_tokens = (state.gravity_tokens
                + elapsed * coupling.gravity.requests_per_second)
                .min(coupling.gravity.burst);
            state.gravity_last_refill = now;
        } else {
            state.gravity_tokens = state.gravity_tokens.min(coupling.gravity.burst);
        }
        if state.gravity_tokens >= 1.0 {
            state.gravity_tokens -= 1.0;
            return GravityDecision::Allow;
        }
        let deficit = (1.0 - state.gravity_tokens).max(0.001);
        let retry_after =
            Duration::try_from_secs_f64(deficit / coupling.gravity.requests_per_second)
                .unwrap_or(Duration::from_secs(1))
                .max(Duration::from_millis(1));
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
        if config.mode.is_blocking() {
            GravityDecision::Throttled { retry_after, log }
        } else {
            GravityDecision::Detected { retry_after, log }
        }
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
        );
        SequenceOutcome {
            recorded: true,
            flag,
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
            sessions: SessionTracker::new(),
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
                if status == StatusCode::NOT_FOUND {
                    let normalized = normalize_path(path);
                    let normalized = normalized.as_deref().unwrap_or(path);
                    if !is_static_asset(normalized) {
                        entry.behavior.not_found = entry.behavior.not_found.saturating_add(1);
                        entry.behavior.add_path(normalized);
                        outcome.observed_not_found = true;
                    }
                }
            }

            if scraping_enabled && status == StatusCode::OK {
                let normalized = normalize_path(path);
                let normalized = normalized.as_deref().unwrap_or(path);
                if !is_static_asset(normalized) {
                    entry.behavior.content = entry.behavior.content.saturating_add(1);
                    entry.behavior.add_content_path(normalized);
                }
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
                let normalized = normalize_path(path);
                let normalized = normalized.as_deref().unwrap_or(path);
                let kind = if status == StatusCode::NOT_FOUND && !is_static_asset(normalized) {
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
                };
            }
            return SequenceOutcome::default();
        }
        entry.sequence.ban_recorded = false;
        let flag = apply_sequence(entry, config, now, kind, path, category);
        SequenceOutcome {
            recorded: true,
            flag,
        }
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

        if let Some(until) = entry.banned_until {
            if now < until {
                return Some(Decision::Banned {
                    retry_after: until.saturating_duration_since(now),
                });
            }
            entry.banned_until = None;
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
            entry.banned_until = Some(now + duration);
            entry.behavior.reset(now);
            entry.sequence.reset(now);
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

struct Entry {
    decoy_quota: Option<crate::decoy::Bucket>,
    decoy_log: Option<Instant>,
    decoy_coupling: Option<DecoyCouplingEntry>,
    tokens: f64,
    last_refill: Instant,
    violations: u32,
    window_start: Instant,
    banned_until: Option<Instant>,
    ban_count: u32,
    connections: u32,
    last_seen: Instant,
    behavior: BehaviorEntry,
    sequence: SequenceEntry,
    throttle: ThrottleLog,
}

struct DecoyCouplingEntry {
    engaged_at: Instant,
    engaged_until: Instant,
    cors_immune: bool,
    gravity_tokens: f64,
    gravity_last_refill: Instant,
    gravity_log_at: Option<Instant>,
    gravity_log_suppressed: u32,
    sequence_window_start: Option<Instant>,
    last_admin_lock_log: Option<Instant>,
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
            ban_count: 0,
            connections: 0,
            last_seen: now,
            behavior: BehaviorEntry::new(now),
            sequence: SequenceEntry::new(now),
            throttle: ThrottleLog::default(),
        }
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
    kinds: u8,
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

    fn triggered(&self, config: &SequenceConfig) -> bool {
        self.score_long >= config.threshold
            && self.kinds.count_ones() >= config.min_dimensions
            && self.windows >= config.min_windows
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
    apply_sequence_weighted(entry, config, now, kind, path, category, kind.weight())
}

fn apply_sequence_weighted(
    entry: &mut Entry,
    config: &Protection,
    now: Instant,
    kind: SequenceKind,
    path: &str,
    category: Option<&str>,
    weight: f64,
) -> Option<SequenceFlag> {
    let sequence = &config.behavior.sequence;
    entry.sequence.roll(now, sequence);
    let normalized = normalize_path(path);
    let canonical = normalized.as_deref().unwrap_or(path);
    entry
        .sequence
        .record_weighted(kind, canonical, path, category, weight);

    if entry.sequence.flagged || !entry.sequence.triggered(sequence) {
        return None;
    }
    entry.sequence.flagged = true;
    let mut flag = SequenceFlag {
        score: entry.sequence.score_long,
        score_short: entry.sequence.score_short,
        kinds: entry.sequence.kinds,
        windows: entry.sequence.windows,
        action: sequence.action,
        ban: None,
    };
    if sequence.action == BehaviorAction::Block && config.mode.is_blocking() {
        flag.ban = Some(apply_sequence_ban(entry, config, now));
    }
    Some(flag)
}

fn apply_sequence_ban(entry: &mut Entry, config: &Protection, now: Instant) -> Duration {
    entry.violations = 0;
    entry.window_start = now;
    entry.ban_count = entry.ban_count.saturating_add(1);
    let duration = escalated_duration(
        config.behavior.sequence.ban,
        config.ban.max_duration,
        entry.ban_count,
    );
    entry.banned_until = Some(now + duration);
    entry.behavior.reset(now);
    entry.sequence.reset(now);
    entry.sequence.ban_recorded = true;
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
    if entry.behavior.requests == 0 {
        return false;
    }
    entry.behavior.requests >= behavior.min_requests
        && f64::from(entry.behavior.not_found) / f64::from(entry.behavior.requests)
            >= behavior.enumeration.not_found_ratio
        && entry.behavior.distinct_paths() >= behavior.enumeration.distinct_paths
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
    entry.banned_until = Some(now + duration);
    duration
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
    ];
    const EXTENSIONS: &[&str] = &[
        "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico",
        "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav", "ogg", "flac", "m4a",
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

/// Fail-closed static-asset check for Asymmetric Gravity: exempt a `GET`/`HEAD`
/// path only when every decoded, normalized, and matrix-stripped form is a
/// static asset and contains no parent-segment traversal (`..`).
fn all_path_forms_static(path: &str) -> bool {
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
                exempt_static: true,
            },
            sequence: crate::decoy::config::CouplingSequence {
                enabled: true,
                weight: 4.0,
            },
            lock_admin_access: crate::decoy::config::AdminLockdown {
                enabled: true,
                scope: crate::decoy::config::AdminLockScope::Source,
                ttl: Duration::from_secs(1800),
            },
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
        assert_eq!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        );

        // Engage the source; initial burst = 2.0.
        let update = state.record_decoy_engagement(source, &cfg, &coupling, true);
        assert!(update.newly_engaged);
        assert!(update.log_admin_lock);

        // Consume burst = 2 on dynamic origin requests.
        assert_eq!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        );
        assert_eq!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        );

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
            assert_eq!(
                state.check_decoy_gravity(
                    source,
                    &Method::GET,
                    static_path,
                    false,
                    &cfg,
                    &coupling
                ),
                GravityDecision::Allow,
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
        assert_eq!(
            state.check_decoy_gravity(source, &Method::GET, "/api/posts", false, &cfg, &coupling),
            GravityDecision::Allow
        );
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
}
