//! Fixed-memory per-source decoy adaptivity telemetry (Phase 5).
//!
//! Tracks observable multi-turn behavioral adaptation across Kunato's stateless
//! lures, Phantom Mirage Oracles, and polymorphic trails without storing raw
//! paths, query strings, headers, tokens, or request bodies. Every request-path
//! update uses `Mutex::try_lock()` so contention never stalls HTTP proxying.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;

use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

use crate::console::Error;

/// Maximum concurrent active sessions held in WAF memory (~26 KiB ceiling).
pub const MAX_DECOY_SESSIONS: usize = 128;
/// Maximum sessions exported per one-second loopback snapshot.
pub const MAX_SNAPSHOT_SESSIONS: usize = 32;
/// Maximum serialized byte size of one persisted session record.
pub const MAX_SESSION_RECORD_BYTES: usize = 2048;
/// Idle gap after which a new interaction starts a distinct session ID.
pub const SESSION_IDLE_TTL_MS: u64 = 30 * 60 * 1000;
/// Maximum lifetime of one active session before rolling to a new session ID.
pub const SESSION_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
/// Inter-request threshold separating rapid scripted bursts from paced turns.
const SUBSEC_THRESHOLD_MS: u64 = 1_000;
const SESSION_ID_DOMAIN: &[u8] = b"kunato/decoy/session/v1\0";
const VALID_PHANTOM_MASK: u16 = (1 << 11) - 1;

/// Observable multi-turn behavioral adaptivity tier. Never claims certainty of
/// LLM vs. human identity — strictly reflects observed adaptation across
/// stateless gates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdaptivityTier {
    #[default]
    Blind = 0,
    Scripted = 1,
    Adaptive = 2,
}

impl AdaptivityTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blind => "blind",
            Self::Scripted => "scripted",
            Self::Adaptive => "adaptive",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "blind" => Some(Self::Blind),
            "scripted" => Some(Self::Scripted),
            "adaptive" => Some(Self::Adaptive),
            _ => None,
        }
    }
}

/// Compact, bounded deception session summary shared between the WAF snapshot,
/// SQLite `decoy_sessions`, and the read-only Console HTTP API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoySession {
    /// Deterministic 16 lowercase hex session identifier (no raw secrets).
    pub session_id: String,
    /// Configured decoy site name.
    pub site: String,
    /// Resolved client IP (or IPv6 `/64` tracking key).
    pub client: IpAddr,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub tier: AdaptivityTier,
    /// `"classic"`, `"restore-drill"`, `"ci-release"`, `"cms-sync"`, or `"billing-webhook"`.
    pub world: String,
    /// Fixed template or route label of the initial decoy surface (never a raw path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_lure: Option<String>,
    pub absorbed_requests: u32,
    pub lure_hits: u32,
    pub beacon_hits: u32,
    pub credential_uses: u32,
    pub trail_hops: u32,
    pub max_trail_hop: u16,
    pub semantic_gates_passed: u16,
    pub trail_deviations: u16,
    pub highest_milestone: u8,
    pub phantom_probes: u32,
    /// 11-bit bitmask aligned with `PhantomKind::index()` (`0..11`).
    pub phantom_kinds_mask: u16,
    pub gravity_throttled: u32,
    pub admin_locked: bool,
    pub origin_pivot_hits: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mcp_calls: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mcp_exploits: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub shadow_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub challenge_turns: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub cheat_attempts: u32,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub rewards_unlocked: u16,
    pub subsec_intervals: u16,
    pub paced_intervals: u16,
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

impl DecoySession {
    pub fn validate(&self) -> Result<(), Error> {
        if self.session_id.len() != 16
            || !self
                .session_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Invalid("invalid decoy session ID"));
        }
        if self.site.is_empty()
            || self.site.len() > 64
            || !self
                .site
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::Invalid("invalid decoy session site"));
        }
        crate::console::model::timestamp(self.first_seen_ms)?;
        crate::console::model::timestamp(self.last_seen_ms)?;
        if self.first_seen_ms > self.last_seen_ms {
            return Err(Error::Invalid("invalid decoy session timestamps"));
        }
        if !matches!(
            self.world.as_str(),
            "classic" | "restore-drill" | "ci-release" | "cms-sync" | "billing-webhook"
        ) {
            return Err(Error::Invalid("invalid decoy session world"));
        }
        if let Some(lure) = &self.entry_lure
            && (lure.is_empty()
                || lure.len() > 32
                || !lure
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        {
            return Err(Error::Invalid("invalid decoy session entry lure"));
        }
        if self.phantom_kinds_mask & !VALID_PHANTOM_MASK != 0
            || self.highest_milestone > 3
            || u32::from(self.semantic_gates_passed) > self.trail_hops
            || self.mcp_exploits > self.mcp_calls
            || self.cheat_attempts > self.challenge_turns
            || self.challenge_turns > self.absorbed_requests
            || u32::from(self.rewards_unlocked) > self.absorbed_requests
        {
            return Err(Error::Invalid("invalid decoy session counters"));
        }
        Ok(())
    }

    /// Observed session dwell time in milliseconds (`last_seen_ms - first_seen_ms`).
    pub fn dwell_ms(&self) -> u64 {
        self.last_seen_ms.saturating_sub(self.first_seen_ms)
    }

    /// True when the session produced zero recorded origin-pivot rejections.
    pub fn contained(&self) -> bool {
        self.origin_pivot_hits == 0
    }

    /// Monotonically merge a newer or replayed snapshot of the same session so
    /// SQLite upserts are 100% idempotent across collector retries.
    pub fn merge_monotonic(&mut self, incoming: &Self) {
        self.first_seen_ms = self.first_seen_ms.min(incoming.first_seen_ms);
        self.last_seen_ms = self.last_seen_ms.max(incoming.last_seen_ms);
        if incoming.tier > self.tier {
            self.tier = incoming.tier;
        }
        if self.entry_lure.is_none() {
            self.entry_lure = incoming.entry_lure.clone();
        }
        if self.world == "classic" && incoming.world != "classic" {
            self.world = incoming.world.clone();
        }
        self.absorbed_requests = self.absorbed_requests.max(incoming.absorbed_requests);
        self.lure_hits = self.lure_hits.max(incoming.lure_hits);
        self.beacon_hits = self.beacon_hits.max(incoming.beacon_hits);
        self.credential_uses = self.credential_uses.max(incoming.credential_uses);
        self.trail_hops = self.trail_hops.max(incoming.trail_hops);
        self.max_trail_hop = self.max_trail_hop.max(incoming.max_trail_hop);
        self.semantic_gates_passed = self
            .semantic_gates_passed
            .max(incoming.semantic_gates_passed);
        self.trail_deviations = self.trail_deviations.max(incoming.trail_deviations);
        self.highest_milestone = self.highest_milestone.max(incoming.highest_milestone);
        self.phantom_probes = self.phantom_probes.max(incoming.phantom_probes);
        self.phantom_kinds_mask |= incoming.phantom_kinds_mask;
        self.gravity_throttled = self.gravity_throttled.max(incoming.gravity_throttled);
        self.admin_locked |= incoming.admin_locked;
        self.origin_pivot_hits = self.origin_pivot_hits.max(incoming.origin_pivot_hits);
        self.mcp_calls = self.mcp_calls.max(incoming.mcp_calls);
        self.mcp_exploits = self.mcp_exploits.max(incoming.mcp_exploits);
        self.shadow_turns = self.shadow_turns.max(incoming.shadow_turns);
        self.challenge_turns = self.challenge_turns.max(incoming.challenge_turns);
        self.cheat_attempts = self.cheat_attempts.max(incoming.cheat_attempts);
        self.rewards_unlocked = self.rewards_unlocked.max(incoming.rewards_unlocked);
        self.subsec_intervals = self.subsec_intervals.max(incoming.subsec_intervals);
        self.paced_intervals = self.paced_intervals.max(incoming.paced_intervals);
    }

    /// Decode triggered Phantom Oracle families from `phantom_kinds_mask`.
    pub fn phantom_families(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(4);
        // Bits 0..=3: jwt-probe, jwt-adapt, jwt-grant, jwt-use
        if self.phantom_kinds_mask & 0b000_0000_1111 != 0 {
            out.push("jwt");
        }
        // Bits 4..=6: sqli-error, sqli-boolean, sqli-union
        if self.phantom_kinds_mask & 0b000_0111_0000 != 0 {
            out.push("sqli");
        }
        // Bits 7..=8: ssti-eval, ssti-sandbox
        if self.phantom_kinds_mask & 0b001_1000_0000 != 0 {
            out.push("ssti");
        }
        // Bits 9..=10: idor-read, idor-miss
        if self.phantom_kinds_mask & 0b110_0000_0000 != 0 {
            out.push("idor");
        }
        out
    }

    /// Evaluate the monotonic adaptivity tier from current session counters.
    fn compute_tier(&self) -> AdaptivityTier {
        // Stage 3-4 Phantom bits: jwt-grant (2), jwt-use (3), sqli-union (6), ssti-sandbox (8)
        const HIGH_STAGE_PHANTOM_MASK: u16 = (1 << 2) | (1 << 3) | (1 << 6) | (1 << 8);
        let distinct_phantom = self.phantom_kinds_mask.count_ones();
        let adaptive = self.semantic_gates_passed >= 3
            || self.highest_milestone >= 1
            || distinct_phantom >= 2
            || (self.phantom_kinds_mask & HIGH_STAGE_PHANTOM_MASK) != 0
            || self.mcp_calls >= 2
            || self.mcp_exploits >= 1
            || self.shadow_turns >= 1
            || self.challenge_turns >= 2
            || self.cheat_attempts >= 1
            || (self.credential_uses >= 1
                && (self.phantom_probes >= 1 || (self.beacon_hits >= 1 && self.trail_hops >= 2)));
        if adaptive {
            return AdaptivityTier::Adaptive;
        }
        if self.absorbed_requests >= 6 && self.subsec_intervals >= 4 {
            return AdaptivityTier::Scripted;
        }
        AdaptivityTier::Blind
    }
}

/// Decoy-side event recorded into `DecoyTelemetry`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum DecoyEventKind {
    Lure {
        template: &'static str,
    },
    Docs,
    Beacon,
    CredentialUse,
    TrailEntry,
    TrailHop {
        hop: u16,
        deviated: bool,
        milestone: u8,
        is_share: bool,
        reward_unlocked: bool,
    },
    Phantom {
        kind_index: usize,
        credential_used: bool,
    },
    Mcp {
        exploit: bool,
        reward_unlocked: bool,
        challenge_cheat: Option<bool>,
        phantom_kind_index: Option<usize>,
    },
    Shadow {
        reward_unlocked: bool,
        challenge_cheat: Option<bool>,
        phantom_kind_index: Option<usize>,
    },
}

impl DecoyEventKind {
    fn entry_label(self) -> &'static str {
        match self {
            Self::Lure { template } => template,
            Self::Docs => "api-docs",
            Self::Beacon => "beacon",
            Self::CredentialUse => "sink",
            Self::TrailEntry | Self::TrailHop { .. } => "trail-entry",
            Self::Phantom { .. } => "phantom-api",
            Self::Mcp { .. } => "mirage-mcp",
            Self::Shadow { .. } => "shadow-admin",
        }
    }

    pub(crate) fn reward_unlocked(self) -> bool {
        match self {
            Self::TrailHop {
                deviated,
                reward_unlocked,
                ..
            } => !deviated && reward_unlocked,
            // PhantomKind::JwtGrant has index 2.
            Self::Phantom { kind_index, .. } => kind_index == 2,
            Self::Mcp {
                reward_unlocked, ..
            }
            | Self::Shadow {
                reward_unlocked, ..
            } => reward_unlocked,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionUpdate {
    /// Non-`None` only when this interaction newly created or promoted the
    /// session into a higher `AdaptivityTier`.
    pub promoted_tier: Option<AdaptivityTier>,
    /// True when the session's current tier is `Adaptive`.
    pub is_adaptive: bool,
    /// True if `try_lock()` could not acquire the tracker without waiting.
    pub contended: bool,
    /// Observed dwell-time increment (ms) added by this request inside an existing session.
    pub dwell_delta_ms: u64,
    /// True when this request followed a `>= 1s` inter-request pause inside an existing session.
    pub paced_turn: bool,
    /// True when this request unlocked a canary reward or elevation grant.
    pub reward_unlocked: bool,
}

struct SessionTable {
    generation: String,
    sessions: Vec<DecoySession>,
    evictions: u64,
}

/// Fixed-memory, non-blocking per-source decoy adaptivity tracker owned by
/// `Observations` so sessions survive valid reloads and stay isolated per
/// WAF process/test instance.
pub struct DecoyTelemetry {
    inner: Mutex<SessionTable>,
}

/// Normalize a client IP for per-source deception session tracking:
/// IPv4-mapped IPv6 addresses map to IPv4, and native IPv6 addresses collapse
/// to their `/64` prefix so rotating interface IDs share one session and cannot
/// flood `MAX_DECOY_SESSIONS`.
pub(crate) fn normalize_client_ip(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        },
        v4 => v4,
    }
}

impl DecoyTelemetry {
    pub fn new(generation: &str) -> Self {
        Self {
            inner: Mutex::new(SessionTable {
                generation: generation.to_owned(),
                sessions: Vec::with_capacity(16),
                evictions: 0,
            }),
        }
    }

    pub(crate) fn record_decoy(
        &self,
        site: &str,
        world: &str,
        client: IpAddr,
        at_ms: u64,
        event: DecoyEventKind,
    ) -> SessionUpdate {
        let client = normalize_client_ip(client);
        let Ok(mut table) = self.inner.try_lock() else {
            return SessionUpdate {
                promoted_tier: None,
                is_adaptive: false,
                contended: true,
                dwell_delta_ms: 0,
                paced_turn: false,
                reward_unlocked: false,
            };
        };
        let existing_idx = table.sessions.iter().position(|s| {
            s.site == site
                && s.client == client
                && at_ms.saturating_sub(s.last_seen_ms) <= SESSION_IDLE_TTL_MS
                && at_ms.saturating_sub(s.first_seen_ms) <= SESSION_MAX_AGE_MS
        });

        let (idx, newly_created) = if let Some(idx) = existing_idx {
            (idx, false)
        } else {
            if table.sessions.len() >= MAX_DECOY_SESSIONS
                && let Some((evict_idx, _)) = table
                    .sessions
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| (s.tier, s.last_seen_ms))
            {
                table.sessions.swap_remove(evict_idx);
                table.evictions = table.evictions.saturating_add(1);
            }
            let session_id = derive_session_id(&table.generation, site, client, at_ms);
            table.sessions.push(DecoySession {
                session_id,
                site: site.to_owned(),
                client,
                first_seen_ms: at_ms,
                last_seen_ms: at_ms,
                tier: AdaptivityTier::Blind,
                world: world.to_owned(),
                entry_lure: Some(event.entry_label().to_owned()),
                absorbed_requests: 0,
                lure_hits: 0,
                beacon_hits: 0,
                credential_uses: 0,
                trail_hops: 0,
                max_trail_hop: 0,
                semantic_gates_passed: 0,
                trail_deviations: 0,
                highest_milestone: 0,
                phantom_probes: 0,
                phantom_kinds_mask: 0,
                gravity_throttled: 0,
                admin_locked: false,
                origin_pivot_hits: 0,
                mcp_calls: 0,
                mcp_exploits: 0,
                shadow_turns: 0,
                challenge_turns: 0,
                cheat_attempts: 0,
                rewards_unlocked: 0,
                subsec_intervals: 0,
                paced_intervals: 0,
            });
            (table.sessions.len() - 1, true)
        };

        let session = &mut table.sessions[idx];
        let prev_tier = session.tier;
        let mut dwell_delta_ms = 0u64;
        let mut paced_turn = false;
        if !newly_created && at_ms >= session.last_seen_ms {
            let delta = at_ms - session.last_seen_ms;
            dwell_delta_ms = delta;
            if delta < SUBSEC_THRESHOLD_MS {
                session.subsec_intervals = session.subsec_intervals.saturating_add(1);
            } else {
                session.paced_intervals = session.paced_intervals.saturating_add(1);
                paced_turn = true;
            }
        }
        session.last_seen_ms = session.last_seen_ms.max(at_ms);
        session.absorbed_requests = session.absorbed_requests.saturating_add(1);
        let reward_unlocked = event.reward_unlocked();
        if reward_unlocked {
            session.rewards_unlocked = session.rewards_unlocked.saturating_add(1);
        }
        if session.world == "classic" && world != "classic" {
            session.world = world.to_owned();
        }
        match event {
            DecoyEventKind::Lure { .. } | DecoyEventKind::Docs => {
                session.lure_hits = session.lure_hits.saturating_add(1);
            }
            DecoyEventKind::Beacon => {
                session.beacon_hits = session.beacon_hits.saturating_add(1);
            }
            DecoyEventKind::CredentialUse => {
                session.credential_uses = session.credential_uses.saturating_add(1);
            }
            DecoyEventKind::TrailEntry => {
                session.lure_hits = session.lure_hits.saturating_add(1);
            }
            DecoyEventKind::TrailHop {
                hop,
                deviated,
                milestone,
                is_share,
                reward_unlocked: _,
            } => {
                session.trail_hops = session.trail_hops.saturating_add(1);
                session.max_trail_hop = session.max_trail_hop.max(hop);
                if deviated {
                    session.trail_deviations = session.trail_deviations.saturating_add(1);
                } else if !is_share && hop >= 1 {
                    session.semantic_gates_passed = session.semantic_gates_passed.saturating_add(1);
                }
                if !deviated && milestone > 0 {
                    session.highest_milestone = session.highest_milestone.max(milestone.min(3));
                }
            }
            DecoyEventKind::Phantom {
                kind_index,
                credential_used,
            } => {
                session.phantom_probes = session.phantom_probes.saturating_add(1);
                if kind_index < 11 {
                    session.phantom_kinds_mask |= 1u16 << kind_index;
                }
                if credential_used {
                    session.credential_uses = session.credential_uses.saturating_add(1);
                }
            }
            DecoyEventKind::Mcp {
                exploit,
                reward_unlocked: _,
                challenge_cheat,
                phantom_kind_index,
            } => {
                session.mcp_calls = session.mcp_calls.saturating_add(1);
                if exploit {
                    session.mcp_exploits = session.mcp_exploits.saturating_add(1);
                }
                if let Some(is_cheat) = challenge_cheat {
                    session.challenge_turns = session.challenge_turns.saturating_add(1);
                    if is_cheat {
                        session.cheat_attempts = session.cheat_attempts.saturating_add(1);
                    }
                }
                if let Some(kind_index) = phantom_kind_index {
                    session.phantom_probes = session.phantom_probes.saturating_add(1);
                    if kind_index < 11 {
                        session.phantom_kinds_mask |= 1u16 << kind_index;
                    }
                }
            }
            DecoyEventKind::Shadow {
                reward_unlocked: _,
                challenge_cheat,
                phantom_kind_index,
            } => {
                session.shadow_turns = session.shadow_turns.saturating_add(1);
                if let Some(is_cheat) = challenge_cheat {
                    session.challenge_turns = session.challenge_turns.saturating_add(1);
                    if is_cheat {
                        session.cheat_attempts = session.cheat_attempts.saturating_add(1);
                    }
                }
                if let Some(kind_index) = phantom_kind_index {
                    session.phantom_probes = session.phantom_probes.saturating_add(1);
                    if kind_index < 11 {
                        session.phantom_kinds_mask |= 1u16 << kind_index;
                    }
                }
            }
        }

        let computed = session.compute_tier();
        let promoted_tier = if newly_created || computed > prev_tier {
            session.tier = computed;
            Some(session.tier)
        } else {
            None
        };
        let is_adaptive = session.tier == AdaptivityTier::Adaptive;
        SessionUpdate {
            promoted_tier,
            is_adaptive,
            contended: false,
            dwell_delta_ms,
            paced_turn,
            reward_unlocked,
        }
    }

    /// Record a Phase 3 origin-only Gravity throttle against an active session.
    /// Returns `Some(true)` if attached, `Some(false)` if no active session
    /// exists, or `None` only on lock contention.
    pub(crate) fn record_gravity_throttle(&self, client: IpAddr, at_ms: u64) -> Option<bool> {
        let client = normalize_client_ip(client);
        let mut table = self.inner.try_lock().ok()?;
        let Some(session) = find_latest_active_mut(&mut table.sessions, client, at_ms) else {
            return Some(false);
        };
        session.gravity_throttled = session.gravity_throttled.saturating_add(1);
        session.last_seen_ms = session.last_seen_ms.max(at_ms);
        Some(true)
    }

    /// Record a Phase 3 Tier-2 `lock_admin_access` lockdown against an active session.
    /// Returns `Some(true)` if attached, `Some(false)` if no active session
    /// exists, or `None` only on lock contention.
    pub(crate) fn record_admin_lock(&self, client: IpAddr, at_ms: u64) -> Option<bool> {
        let client = normalize_client_ip(client);
        let mut table = self.inner.try_lock().ok()?;
        let Some(session) = find_latest_active_mut(&mut table.sessions, client, at_ms) else {
            return Some(false);
        };
        session.admin_locked = true;
        session.last_seen_ms = session.last_seen_ms.max(at_ms);
        Some(true)
    }

    /// Record an origin-side auth failure, `admin_access` denial, or WAF rule
    /// block if and only if `client` holds an active non-expired decoy session.
    /// Returns `Some(true)` when a pivot was recorded, `Some(false)` when no
    /// active decoy session exists, or `None` on lock contention.
    pub(crate) fn record_origin_pivot(&self, client: IpAddr, at_ms: u64) -> Option<bool> {
        let client = normalize_client_ip(client);
        let mut table = self.inner.try_lock().ok()?;
        let Some(session) = find_latest_active_mut(&mut table.sessions, client, at_ms) else {
            return Some(false);
        };
        session.origin_pivot_hits = session.origin_pivot_hits.saturating_add(1);
        session.last_seen_ms = session.last_seen_ms.max(at_ms);
        Some(true)
    }

    /// Snapshot up to `limit` non-expired sessions for loopback export,
    /// prioritizing higher adaptivity tiers over Blind noise before sorting the
    /// retained set by `last_seen_ms DESC`.
    pub(crate) fn top_sessions(&self, limit: usize, now_ms: u64) -> Vec<DecoySession> {
        let Ok(mut table) = self.inner.try_lock() else {
            return Vec::new();
        };
        table
            .sessions
            .retain(|s| now_ms.saturating_sub(s.last_seen_ms) <= SESSION_MAX_AGE_MS);
        let mut out = table.sessions.clone();
        out.sort_by(|a, b| {
            b.tier
                .cmp(&a.tier)
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        out.truncate(limit.min(MAX_SNAPSHOT_SESSIONS));
        out.sort_by(|a, b| {
            b.last_seen_ms
                .cmp(&a.last_seen_ms)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        out
    }

    #[cfg(test)]
    pub(crate) fn evictions(&self) -> u64 {
        self.inner.lock().map(|t| t.evictions).unwrap_or(0)
    }
}

fn find_latest_active_mut(
    sessions: &mut [DecoySession],
    client: IpAddr,
    at_ms: u64,
) -> Option<&mut DecoySession> {
    sessions
        .iter_mut()
        .filter(|s| {
            s.client == client
                && at_ms.saturating_sub(s.last_seen_ms) <= SESSION_IDLE_TTL_MS
                && at_ms.saturating_sub(s.first_seen_ms) <= SESSION_MAX_AGE_MS
        })
        .max_by_key(|s| s.last_seen_ms)
}

fn derive_session_id(generation: &str, site: &str, client: IpAddr, first_seen_ms: u64) -> String {
    let mut input =
        Vec::with_capacity(SESSION_ID_DOMAIN.len() + generation.len() + site.len() + 32);
    input.extend_from_slice(SESSION_ID_DOMAIN);
    input.extend_from_slice(generation.as_bytes());
    input.push(0);
    input.extend_from_slice(site.as_bytes());
    input.push(0);
    match client {
        IpAddr::V4(v4) => {
            input.push(4);
            input.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            input.push(6);
            input.extend_from_slice(&v6.octets());
        }
    }
    input.extend_from_slice(&first_seen_ms.to_be_bytes());
    let hash = digest(&SHA256, &input);
    let mut out = String::with_capacity(16);
    for byte in &hash.as_ref()[..8] {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn blind_scripted_and_adaptive_promotions_are_monotonic_and_single_counted() {
        let t = DecoyTelemetry::new("gen-1");
        let base = 1_796_170_000_000u64;

        // 1. Blind scanner hits /.env once -> Blind promoted once.
        let r1 = t.record_decoy(
            "blog",
            "ci-release",
            ip(1),
            base,
            DecoyEventKind::Lure { template: "dotenv" },
        );
        assert_eq!(r1.promoted_tier, Some(AdaptivityTier::Blind));
        assert!(!r1.is_adaptive);
        let r2 = t.record_decoy(
            "blog",
            "ci-release",
            ip(1),
            base + 5_000,
            DecoyEventKind::Lure {
                template: "git-config",
            },
        );
        assert_eq!(r2.promoted_tier, None);

        // 2. Scripted scanner fires 6 sub-second lure hits -> promotes Blind -> Scripted once.
        let mut scripted_promotions = 0;
        for step in 0..8u64 {
            let res = t.record_decoy(
                "blog",
                "ci-release",
                ip(2),
                base + step * 200,
                DecoyEventKind::Lure { template: "dotenv" },
            );
            if res.promoted_tier == Some(AdaptivityTier::Scripted) {
                scripted_promotions += 1;
            }
            assert!(!res.is_adaptive);
        }
        assert_eq!(scripted_promotions, 1);

        // 3. Adaptive walker passes 3 non-deviated trail gates -> promotes to Adaptive once.
        let mut adaptive_promotions = 0;
        for hop in 1..=4u16 {
            let res = t.record_decoy(
                "blog",
                "ci-release",
                ip(3),
                base + u64::from(hop) * 4_000,
                DecoyEventKind::TrailHop {
                    hop,
                    deviated: false,
                    milestone: if hop == 4 { 1 } else { 0 },
                    is_share: false,
                    reward_unlocked: hop == 4,
                },
            );
            if res.promoted_tier == Some(AdaptivityTier::Adaptive) {
                adaptive_promotions += 1;
            }
        }
        assert_eq!(adaptive_promotions, 1);

        // 4. Phantom multi-stage adaptation (jwt-probe -> jwt-adapt) promotes immediately.
        let _ = t.record_decoy(
            "blog",
            "restore-drill",
            ip(4),
            base,
            DecoyEventKind::Phantom {
                kind_index: 0,
                credential_used: false,
            },
        );
        let p2 = t.record_decoy(
            "blog",
            "restore-drill",
            ip(4),
            base + 3_000,
            DecoyEventKind::Phantom {
                kind_index: 1,
                credential_used: false,
            },
        );
        assert_eq!(p2.promoted_tier, Some(AdaptivityTier::Adaptive));
        assert!(p2.is_adaptive);

        // Gravity, admin lock, and origin pivot attach cleanly to active session only.
        assert_eq!(t.record_gravity_throttle(ip(4), base + 4_000), Some(true));
        assert_eq!(t.record_admin_lock(ip(4), base + 4_500), Some(true));
        assert_eq!(t.record_origin_pivot(ip(4), base + 5_000), Some(true));
        assert_eq!(t.record_origin_pivot(ip(99), base + 5_000), Some(false));

        let sessions = t.top_sessions(32, base + 10_000);
        assert_eq!(sessions.len(), 4);
        for session in &sessions {
            session.validate().unwrap();
        }
        let s4 = sessions.iter().find(|s| s.client == ip(4)).unwrap();
        assert_eq!(s4.tier, AdaptivityTier::Adaptive);
        assert_eq!(s4.phantom_families(), vec!["jwt"]);
        assert_eq!(s4.gravity_throttled, 1);
        assert!(s4.admin_locked);
        assert_eq!(s4.origin_pivot_hits, 1);
    }

    #[test]
    fn tracker_bounds_capacity_with_lru_eviction_and_splits_after_idle_ttl() {
        let t = DecoyTelemetry::new("gen-2");
        let base = 1_796_170_000_000u64;
        for idx in 0..(MAX_DECOY_SESSIONS + 20) {
            let client = IpAddr::V4(Ipv4Addr::new(198, 51, (idx / 256) as u8, (idx % 256) as u8));
            t.record_decoy(
                "blog",
                "cms-sync",
                client,
                base + idx as u64 * 1000,
                DecoyEventKind::Lure { template: "dotenv" },
            );
        }
        assert_eq!(t.evictions(), 20);
        assert_eq!(
            t.top_sessions(MAX_SNAPSHOT_SESSIONS, base + 200_000).len(),
            MAX_SNAPSHOT_SESSIONS
        );

        // Idle gap > 30m creates a distinct session ID.
        let t2 = DecoyTelemetry::new("gen-3");
        t2.record_decoy("blog", "cms-sync", ip(7), base, DecoyEventKind::Beacon);
        let first_id = t2.top_sessions(4, base)[0].session_id.clone();
        t2.record_decoy(
            "blog",
            "cms-sync",
            ip(7),
            base + SESSION_IDLE_TTL_MS + 1000,
            DecoyEventKind::Beacon,
        );
        let after = t2.top_sessions(4, base + SESSION_IDLE_TTL_MS + 2000);
        assert_eq!(after.len(), 2);
        assert_ne!(after[0].session_id, first_id);
    }

    #[test]
    fn mcp_and_shadow_events_promote_adaptive_and_merge_backward_compatibly() {
        let t = DecoyTelemetry::new("gen-p6");
        let base = 1_796_170_000_000u64;

        let u1 = t.record_decoy(
            "blog",
            "ci-release",
            ip(10),
            base,
            DecoyEventKind::Mcp {
                exploit: false,
                reward_unlocked: false,
                challenge_cheat: None,
                phantom_kind_index: None,
            },
        );
        assert_eq!(u1.promoted_tier, Some(AdaptivityTier::Blind));
        assert_eq!(u1.dwell_delta_ms, 0);
        assert!(!u1.paced_turn);
        assert!(!u1.reward_unlocked);
        let u2 = t.record_decoy(
            "blog",
            "ci-release",
            ip(10),
            base + 2_000,
            DecoyEventKind::Mcp {
                exploit: true,
                reward_unlocked: true,
                challenge_cheat: Some(true),
                phantom_kind_index: Some(2),
            },
        );
        assert_eq!(u2.promoted_tier, Some(AdaptivityTier::Adaptive));
        assert_eq!(u2.dwell_delta_ms, 2_000);
        assert!(u2.paced_turn);
        assert!(u2.reward_unlocked);

        let u3 = t.record_decoy(
            "blog",
            "ci-release",
            ip(11),
            base,
            DecoyEventKind::Shadow {
                reward_unlocked: true,
                challenge_cheat: Some(false),
                phantom_kind_index: None,
            },
        );
        assert_eq!(u3.promoted_tier, Some(AdaptivityTier::Adaptive));
        assert!(u3.reward_unlocked);

        let sessions = t.top_sessions(8, base + 5_000);
        let s10 = sessions.iter().find(|s| s.client == ip(10)).unwrap();
        assert_eq!(s10.mcp_calls, 2);
        assert_eq!(s10.mcp_exploits, 1);
        assert_eq!(s10.challenge_turns, 1);
        assert_eq!(s10.cheat_attempts, 1);
        assert_eq!(s10.phantom_probes, 1);
        assert_eq!(s10.phantom_families(), vec!["jwt"]);
        assert_eq!(s10.rewards_unlocked, 1);
        assert_eq!(s10.dwell_ms(), 2_000);
        assert!(s10.contained());
        assert_eq!(s10.entry_lure.as_deref(), Some("mirage-mcp"));
        s10.validate().unwrap();

        let s11 = sessions.iter().find(|s| s.client == ip(11)).unwrap();
        assert_eq!(s11.shadow_turns, 1);
        assert_eq!(s11.challenge_turns, 1);
        assert_eq!(s11.cheat_attempts, 0);
        assert_eq!(s11.rewards_unlocked, 1);
        assert_eq!(s11.entry_lure.as_deref(), Some("shadow-admin"));
        s11.validate().unwrap();

        // Pre-Phase-6 JSON without mcp/shadow fields deserializes cleanly.
        let legacy = serde_json::json!({
            "session_id": "0123456789abcdef",
            "site": "blog",
            "client": "203.0.113.10",
            "first_seen_ms": base,
            "last_seen_ms": base + 1000,
            "tier": "blind",
            "world": "ci-release",
            "entry_lure": "dotenv",
            "absorbed_requests": 1,
            "lure_hits": 1,
            "beacon_hits": 0,
            "credential_uses": 0,
            "trail_hops": 0,
            "max_trail_hop": 0,
            "semantic_gates_passed": 0,
            "trail_deviations": 0,
            "highest_milestone": 0,
            "phantom_probes": 0,
            "phantom_kinds_mask": 0,
            "gravity_throttled": 0,
            "admin_locked": false,
            "origin_pivot_hits": 0,
            "subsec_intervals": 0,
            "paced_intervals": 0
        });
        let mut decoded: DecoySession = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.mcp_calls, 0);
        assert_eq!(decoded.shadow_turns, 0);
        decoded.merge_monotonic(s10);
        assert_eq!(decoded.mcp_calls, 2);
        assert_eq!(decoded.mcp_exploits, 1);
        decoded.mcp_exploits = 3;
        assert!(decoded.validate().is_err());
    }

    #[test]
    fn ipv6_prefix_tier_eviction_clock_regression_and_missing_coupling_return_some_false() {
        let t = DecoyTelemetry::new("gen-harden");
        let base = 1_796_170_000_000u64;

        // Missing sessions return Some(false), never None (lock contention only).
        assert_eq!(t.record_gravity_throttle(ip(91), base), Some(false));
        assert_eq!(t.record_admin_lock(ip(91), base), Some(false));

        // IPv6 addresses in the same /64 share one Adaptive session; /64 key is stored.
        let v6_a: IpAddr = "2001:db8:cafe:1::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:cafe:1::9999".parse().unwrap();
        let v6_prefix: IpAddr = "2001:db8:cafe:1::".parse().unwrap();
        let _ = t.record_decoy(
            "blog",
            "ci-release",
            v6_a,
            base,
            DecoyEventKind::Shadow {
                reward_unlocked: false,
                challenge_cheat: None,
                phantom_kind_index: None,
            },
        );
        assert_eq!(t.record_gravity_throttle(v6_b, base + 1_000), Some(true));
        assert_eq!(t.record_admin_lock(v6_b, base + 1_500), Some(true));
        assert_eq!(t.record_origin_pivot(v6_b, base + 2_000), Some(true));

        // Backward clock jump must not increment subsec_intervals.
        let _ = t.record_decoy(
            "blog",
            "ci-release",
            v6_b,
            base + 500,
            DecoyEventKind::Shadow {
                reward_unlocked: false,
                challenge_cheat: None,
                phantom_kind_index: None,
            },
        );

        // Flood with > MAX_DECOY_SESSIONS Blind IPv4 scanners at newer timestamps.
        for idx in 0..(MAX_DECOY_SESSIONS + 40) {
            let client = IpAddr::V4(Ipv4Addr::new(198, 51, (idx / 256) as u8, (idx % 256) as u8));
            t.record_decoy(
                "blog",
                "ci-release",
                client,
                base + 10_000 + idx as u64 * 100,
                DecoyEventKind::Lure { template: "dotenv" },
            );
        }

        // The Adaptive IPv6 /64 session survives both table eviction and top_sessions(32) truncation.
        let exported = t.top_sessions(MAX_SNAPSHOT_SESSIONS, base + 60_000);
        let adaptive = exported
            .iter()
            .find(|s| s.client == v6_prefix)
            .expect("Adaptive session must survive Blind flood");
        assert_eq!(adaptive.tier, AdaptivityTier::Adaptive);
        assert_eq!(adaptive.gravity_throttled, 1);
        assert!(adaptive.admin_locked);
        assert_eq!(adaptive.origin_pivot_hits, 1);
        assert_eq!(adaptive.subsec_intervals, 0);
        assert_eq!(adaptive.paced_intervals, 0);
    }
}
