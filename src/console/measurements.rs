//! Bounded supplementary measurements and mergeable estimation contracts.

use super::{Error, model::RejectionReason};
use aws_lc_rs::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_DIMENSIONS: usize = 128;
pub const MAX_RANKS: usize = 16;
pub const MAX_COUNTRIES: usize = 64;
pub const SKETCH_REGISTERS: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencyMeasurements {
    pub count: u64,
    pub sum_us: u64,
    pub min_us: Option<u64>,
    pub max_us: Option<u64>,
}

impl LatencyMeasurements {
    pub fn record(&mut self, micros: u64) {
        self.count = self.count.saturating_add(1);
        self.sum_us = self.sum_us.saturating_add(micros);
        self.min_us = Some(self.min_us.map_or(micros, |value| value.min(micros)));
        self.max_us = Some(self.max_us.map_or(micros, |value| value.max(micros)));
    }
    pub fn mean_us(&self) -> Option<f64> {
        (self.count != 0).then(|| self.sum_us as f64 / self.count as f64)
    }
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        self.count = add(self.count, other.count)?;
        self.sum_us = add(self.sum_us, other.sum_us)?;
        self.min_us = minimum(self.min_us, other.min_us);
        self.max_us = maximum(self.max_us, other.max_us);
        Ok(())
    }
    fn validate(&self) -> Result<(), Error> {
        if self.min_us.is_some() != (self.count != 0)
            || self.max_us.is_some() != (self.count != 0)
            || self.min_us > self.max_us
            || (self.count == 0 && self.sum_us != 0)
            || self.min_us.is_some_and(|min| {
                u128::from(min) * u128::from(self.count) > u128::from(self.sum_us)
            })
            || self.max_us.is_some_and(|max| {
                u128::from(max) * u128::from(self.count) < u128::from(self.sum_us)
            })
        {
            return Err(Error::Invalid("invalid supplementary latency"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimensionKind {
    Site,
    AttackClass,
    Category,
    Rule,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DimensionCounts {
    pub requests: u64,
    pub rejected: u64,
    pub logged_requests: u64,
    pub allow_matches: u64,
    pub log_matches: u64,
    pub block_matches: u64,
    pub upstream_failures: u64,
    pub upstream_timeouts: u64,
    pub latency: LatencyMeasurements,
}

impl DimensionCounts {
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        self.requests = add(self.requests, other.requests)?;
        self.rejected = add(self.rejected, other.rejected)?;
        self.logged_requests = add(self.logged_requests, other.logged_requests)?;
        self.allow_matches = add(self.allow_matches, other.allow_matches)?;
        self.log_matches = add(self.log_matches, other.log_matches)?;
        self.block_matches = add(self.block_matches, other.block_matches)?;
        self.upstream_failures = add(self.upstream_failures, other.upstream_failures)?;
        self.upstream_timeouts = add(self.upstream_timeouts, other.upstream_timeouts)?;
        self.latency.merge(&other.latency)
    }
    fn weight(&self) -> u64 {
        self.requests
            .saturating_add(self.allow_matches)
            .saturating_add(self.log_matches)
            .saturating_add(self.block_matches)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DimensionMeasurements {
    pub kind: DimensionKind,
    pub id: String,
    pub label: String,
    pub phase: super::model::Phase,
    pub counts: DimensionCounts,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistinctSketch {
    pub registers: Vec<u8>,
}

impl Default for DistinctSketch {
    fn default() -> Self {
        Self {
            registers: vec![0; SKETCH_REGISTERS],
        }
    }
}
impl DistinctSketch {
    pub fn insert(&mut self, domain: &str, value: &[u8]) {
        let mut bytes = Vec::with_capacity(domain.len() + value.len() + 1);
        bytes.extend_from_slice(domain.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(value);
        let hash = digest(&SHA256, &bytes);
        let mut first = [0; 8];
        first.copy_from_slice(&hash.as_ref()[..8]);
        let hash = u64::from_be_bytes(first);
        let index = (hash & 63) as usize;
        let rank = ((hash >> 6).leading_zeros().saturating_sub(6) + 1) as u8;
        if let Some(register) = self.registers.get_mut(index) {
            *register = (*register).max(rank);
        }
    }
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        self.validate()?;
        other.validate()?;
        for (a, b) in self.registers.iter_mut().zip(&other.registers) {
            *a = (*a).max(*b);
        }
        Ok(())
    }
    pub fn estimate(&self) -> Option<f64> {
        if self.validate().is_err() {
            return None;
        }
        let m = SKETCH_REGISTERS as f64;
        let raw = 0.709 * m * m
            / self
                .registers
                .iter()
                .map(|value| 2_f64.powi(-i32::from(*value)))
                .sum::<f64>();
        let zeros = self.registers.iter().filter(|value| **value == 0).count();
        Some(if raw <= 2.5 * m && zeros != 0 {
            m * (m / zeros as f64).ln()
        } else {
            raw
        })
    }
    pub fn relative_standard_error(&self) -> f64 {
        1.04 / (SKETCH_REGISTERS as f64).sqrt()
    }
    fn validate(&self) -> Result<(), Error> {
        if self.registers.len() != SKETCH_REGISTERS
            || self.registers.iter().any(|value| *value > 59)
        {
            Err(Error::Invalid("invalid distinct sketch"))
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RankingEntry {
    pub key: String,
    pub estimate: u64,
    pub error: u64,
    /// Recorded lower bounds; omitted occurrences may have either disposition.
    pub observed_rejected: u64,
    pub observed_logged: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ranking {
    pub entries: Vec<RankingEntry>,
    pub replacements: u64,
    pub omitted_upper_bound: u64,
}

impl Ranking {
    pub fn record(&mut self, key: &str, rejected: bool, logged: bool) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) {
            entry.estimate = entry.estimate.saturating_add(1);
            entry.observed_rejected = entry.observed_rejected.saturating_add(u64::from(rejected));
            entry.observed_logged = entry.observed_logged.saturating_add(u64::from(logged));
            return;
        }
        let error = self.make_room();
        self.entries.push(RankingEntry {
            key: key.into(),
            estimate: error.saturating_add(1),
            error,
            observed_rejected: u64::from(rejected),
            observed_logged: u64::from(logged),
        });
    }

    /// Add an already-counted observation. Used when merging bounded minute
    /// evidence into an hourly aggregate without replaying every failure.
    pub fn add(&mut self, key: &str, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) {
            entry.estimate = entry.estimate.saturating_add(count);
            return;
        }
        let error = self.make_room();
        self.entries.push(RankingEntry {
            key: key.into(),
            estimate: error.saturating_add(count),
            error,
            observed_rejected: 0,
            observed_logged: 0,
        });
    }

    fn make_room(&mut self) -> u64 {
        if self.entries.len() < MAX_RANKS {
            return self.omitted_upper_bound;
        }
        let index = self
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.estimate)
            .map_or(0, |(index, _)| index);
        self.replacements = self.replacements.saturating_add(1);
        self.entries.swap_remove(index).estimate
    }
    fn minimum_when_full(&self) -> u64 {
        (if self.entries.len() == MAX_RANKS {
            self.entries
                .iter()
                .map(|entry| entry.estimate)
                .min()
                .unwrap_or(0)
        } else {
            0
        })
        .max(self.omitted_upper_bound)
    }
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        let a = self.minimum_when_full();
        let b = other.minimum_when_full();
        let mut merged = Vec::with_capacity(MAX_RANKS * 2);
        for entry in &self.entries {
            let mut value = entry.clone();
            if let Some(other) = other.entries.iter().find(|other| other.key == entry.key) {
                value.estimate = add(value.estimate, other.estimate)?;
                value.error = add(value.error, other.error)?;
                value.observed_rejected = add(value.observed_rejected, other.observed_rejected)?;
                value.observed_logged = add(value.observed_logged, other.observed_logged)?;
            } else {
                value.estimate = add(value.estimate, b)?;
                value.error = add(value.error, b)?;
            }
            merged.push(value);
        }
        for entry in &other.entries {
            if self.entries.iter().any(|old| old.key == entry.key) {
                continue;
            }
            let mut value = entry.clone();
            value.estimate = add(value.estimate, a)?;
            value.error = add(value.error, a)?;
            merged.push(value);
        }
        merged.sort_by(|a, b| b.estimate.cmp(&a.estimate).then_with(|| a.key.cmp(&b.key)));
        self.omitted_upper_bound =
            add(a, b)?.max(merged.get(MAX_RANKS).map_or(0, |entry| entry.estimate));
        merged.truncate(MAX_RANKS);
        self.entries = merged;
        self.replacements = add(self.replacements, other.replacements)?;
        Ok(())
    }
    fn validate(&self) -> Result<(), Error> {
        let mut seen = std::collections::BTreeSet::new();
        if self.entries.len() > MAX_RANKS {
            return Err(Error::Invalid("ranking exceeds bound"));
        }
        for entry in &self.entries {
            safe_text(&entry.key, 160)?;
            if !seen.insert(&entry.key)
                || entry.error > entry.estimate
                || entry.observed_rejected > entry.estimate
                || entry.observed_logged > entry.estimate
            {
                return Err(Error::Invalid("invalid ranking entry"));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    ReloadSuccess,
    ReloadFailure,
    CertificateIssued,
    CertificateCached,
    CertificateFailure,
}

const ACTIVE_OPERATIONS: &[&str] = &[
    "reload_success",
    "reload_failure",
    "certificate_issued",
    "certificate_cached",
    "certificate_failure",
];

fn deserialize_operation_map<'de, D>(deserializer: D) -> Result<BTreeMap<Operation, u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct OperationMapVisitor;

    impl<'de> serde::de::Visitor<'de> for OperationMapVisitor {
        type Value = BTreeMap<Operation, u64>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of operation names to unsigned integer counts")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            let mut seen = 0usize;
            while let Some(key) = access.next_key::<String>()? {
                seen += 1;
                if seen > 11 {
                    return Err(serde::de::Error::custom("too many operation entries"));
                }
                let value = access.next_value::<u64>()?;
                match key.as_str() {
                    "reload_success" => {
                        map.insert(Operation::ReloadSuccess, value);
                    }
                    "reload_failure" => {
                        map.insert(Operation::ReloadFailure, value);
                    }
                    "certificate_issued" => {
                        map.insert(Operation::CertificateIssued, value);
                    }
                    "certificate_cached" => {
                        map.insert(Operation::CertificateCached, value);
                    }
                    "certificate_failure" => {
                        map.insert(Operation::CertificateFailure, value);
                    }
                    // Retired in v0.32.0 when managed rule updates moved out of
                    // the proxy process; ignore them on read so pre-v0.32.0
                    // `history.sqlite3` and `edr-state.json` remain readable.
                    "rules_applied"
                    | "rules_unchanged"
                    | "rules_failure"
                    | "rules_incompatible"
                    | "rules_signature_failure"
                    | "rules_check_started" => {}
                    other => {
                        return Err(serde::de::Error::unknown_variant(other, ACTIVE_OPERATIONS));
                    }
                }
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(OperationMapVisitor)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalState {
    pub generation: String,
    pub observed_at_ms: u64,
    pub configuration_id: String,
    pub categories: Option<u64>,
    pub rules: Option<u64>,
    pub protection_enabled: Option<bool>,
    pub decoys_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_success_enabled: Option<bool>,
    pub rules_update_enabled: Option<bool>,
    pub tls_enabled: Option<bool>,
    pub acme_enabled: Option<bool>,
    pub certificate_expires_at_ms: Option<u64>,
    pub certificate_last_success_ms: Option<u64>,
    pub rules_last_success_ms: Option<u64>,
    #[serde(deserialize_with = "deserialize_operation_map")]
    pub operation_totals: BTreeMap<Operation, u64>,
    #[serde(deserialize_with = "deserialize_operation_map")]
    pub last_operations: BTreeMap<Operation, u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountryCounts {
    pub requests: u64,
    pub rejected: u64,
}

impl CountryCounts {
    fn merge(&mut self, other: &Self) -> Result<(), Error> {
        self.requests = add(self.requests, other.requests)?;
        self.rejected = add(self.rejected, other.rejected)?;
        if self.rejected > self.requests {
            return Err(Error::Invalid("invalid country rejection count"));
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), Error> {
        if self.rejected > self.requests {
            return Err(Error::Invalid("invalid country rejection count"));
        }
        Ok(())
    }
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DecoyActivity {
    pub absorbed_requests: u64,
    pub phantom_probes: u64,
    pub phantom_adaptations: u64,
    pub trail_hops: u64,
    pub semantic_gates_passed: u64,
    pub milestones_reached: u64,
    pub gravity_throttled: u64,
    pub admin_locks: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mcp_calls: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub mcp_exploits: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub shadow_turns: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub challenge_turns: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cheat_attempts: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub dwell_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub paced_turns: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rewards_unlocked: u64,
    pub adaptivity_blind: u64,
    pub adaptivity_scripted: u64,
    pub adaptivity_adaptive: u64,
    /// Top sources producing adaptive decoy signals (bounded Space-Saving ranking).
    pub adaptive_sources: Ranking,
    /// Top decoy-engaged sources that pivoted to real-origin auth/admin/rule rejections.
    pub pivot_sources: Ranking,
}

impl DecoyActivity {
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        self.absorbed_requests = add(self.absorbed_requests, other.absorbed_requests)?;
        self.phantom_probes = add(self.phantom_probes, other.phantom_probes)?;
        self.phantom_adaptations = add(self.phantom_adaptations, other.phantom_adaptations)?;
        self.trail_hops = add(self.trail_hops, other.trail_hops)?;
        self.semantic_gates_passed = add(self.semantic_gates_passed, other.semantic_gates_passed)?;
        self.milestones_reached = add(self.milestones_reached, other.milestones_reached)?;
        self.gravity_throttled = add(self.gravity_throttled, other.gravity_throttled)?;
        self.admin_locks = add(self.admin_locks, other.admin_locks)?;
        self.mcp_calls = add(self.mcp_calls, other.mcp_calls)?;
        self.mcp_exploits = add(self.mcp_exploits, other.mcp_exploits)?;
        self.shadow_turns = add(self.shadow_turns, other.shadow_turns)?;
        self.challenge_turns = add(self.challenge_turns, other.challenge_turns)?;
        self.cheat_attempts = add(self.cheat_attempts, other.cheat_attempts)?;
        self.dwell_ms = add(self.dwell_ms, other.dwell_ms)?;
        self.paced_turns = add(self.paced_turns, other.paced_turns)?;
        self.rewards_unlocked = add(self.rewards_unlocked, other.rewards_unlocked)?;
        self.adaptivity_blind = add(self.adaptivity_blind, other.adaptivity_blind)?;
        self.adaptivity_scripted = add(self.adaptivity_scripted, other.adaptivity_scripted)?;
        self.adaptivity_adaptive = add(self.adaptivity_adaptive, other.adaptivity_adaptive)?;
        self.adaptive_sources.merge(&other.adaptive_sources)?;
        self.pivot_sources.merge(&other.pivot_sources)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.phantom_adaptations > self.phantom_probes
            || self.semantic_gates_passed > self.trail_hops
            || self.mcp_exploits > self.mcp_calls
            || self.cheat_attempts > self.challenge_turns
            || self.challenge_turns > self.absorbed_requests
            || self.paced_turns > self.absorbed_requests
            || self.rewards_unlocked > self.absorbed_requests
        {
            return Err(Error::Invalid("invalid decoy activity measurements"));
        }
        self.adaptive_sources.validate()?;
        self.pivot_sources.validate()?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdditionalMeasurements {
    pub version: u32,
    pub completed_requests: u64,
    pub dimensions: Vec<DimensionMeasurements>,
    pub dimension_overflow: u64,
    #[serde(default)]
    pub countries: BTreeMap<String, CountryCounts>,
    #[serde(default)]
    pub country_overflow: u64,
    /// Authentication-path `401`/`403` responses observed for this source-minute.
    #[serde(default)]
    pub auth_failures: u64,
    /// Top failing sources; omitted sources are bounded by `omitted_upper_bound`.
    #[serde(default)]
    pub auth_sources: Ranking,
    /// Top failing paths, used to distinguish one login endpoint from broad probing.
    #[serde(default)]
    pub auth_paths: Ranking,
    /// Estimated distinct failing sources, merged across minutes.
    #[serde(default)]
    pub unique_auth_sources: DistinctSketch,
    /// Authentication-success outcomes observed for this source-minute.
    #[serde(default)]
    pub auth_successes: u64,
    /// Top sources with successful authentication responses; bounded like the
    /// failure ranking so the success side costs one fixed-size list.
    #[serde(default)]
    pub auth_success_sources: Ranking,
    /// Per-minute aggregated decoy adaptivity, Phantom, steering, coupling, and
    /// pivot telemetry (introduced in supplementary version 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy_activity: Option<DecoyActivity>,
    pub upstream_statuses: BTreeMap<u16, u64>,
    pub reason_latency: BTreeMap<RejectionReason, LatencyMeasurements>,
    pub sources: Ranking,
    pub paths: Ranking,
    pub unique_sources: DistinctSketch,
    pub unique_paths: DistinctSketch,
    pub unique_credentials: DistinctSketch,
    #[serde(deserialize_with = "deserialize_operation_map")]
    pub operations: BTreeMap<Operation, u64>,
    pub state: Option<OperationalState>,
    pub missed_updates: Option<u64>,
    pub export_omissions: u64,
    pub incomplete: bool,
}

impl AdditionalMeasurements {
    pub fn measured() -> Self {
        Self {
            version: 4,
            missed_updates: Some(0),
            ..Self::default()
        }
    }
    pub fn dimension(&mut self, value: DimensionMeasurements) -> Result<(), Error> {
        if let Some(old) = self
            .dimensions
            .iter_mut()
            .find(|old| old.kind == value.kind && old.id == value.id && old.phase == value.phase)
        {
            return old.counts.merge(&value.counts);
        }
        let cap = match value.kind {
            DimensionKind::Site => 16,
            DimensionKind::AttackClass => 24,
            DimensionKind::Category => 32,
            DimensionKind::Rule => 56,
        };
        if self.dimensions.len() >= MAX_DIMENSIONS
            || self
                .dimensions
                .iter()
                .filter(|old| old.kind == value.kind)
                .count()
                >= cap
        {
            self.dimension_overflow = add(self.dimension_overflow, value.counts.weight())?;
            self.incomplete = true;
        } else {
            self.dimensions.push(value);
        }
        Ok(())
    }
    pub fn country(&mut self, code: &str, rejected: bool) -> Result<(), Error> {
        if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()) {
            return Err(Error::Invalid("invalid country code"));
        }
        if let Some(counts) = self.countries.get_mut(code) {
            counts.requests = add(counts.requests, 1)?;
            if rejected {
                counts.rejected = add(counts.rejected, 1)?;
            }
            return Ok(());
        }
        if self.countries.len() >= MAX_COUNTRIES {
            self.country_overflow = add(self.country_overflow, 1)?;
            self.incomplete = true;
            return Ok(());
        }
        self.countries.insert(
            code.to_owned(),
            CountryCounts {
                requests: 1,
                rejected: u64::from(rejected),
            },
        );
        Ok(())
    }

    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        other.validate()?;
        let mixed_decoy_version =
            (self.version >= 4 && other.version < 4) || (self.version < 4 && other.version >= 4);
        self.version = self.version.max(other.version);
        if mixed_decoy_version {
            self.incomplete = true;
        }
        self.completed_requests = add(self.completed_requests, other.completed_requests)?;
        self.dimension_overflow = add(self.dimension_overflow, other.dimension_overflow)?;
        self.missed_updates = match (self.missed_updates, other.missed_updates) {
            (Some(a), Some(b)) => Some(add(a, b)?),
            _ => None,
        };
        self.export_omissions = add(self.export_omissions, other.export_omissions)?;
        self.incomplete |= other.incomplete;
        for value in &other.dimensions {
            self.dimension(value.clone())?;
        }
        self.country_overflow = add(self.country_overflow, other.country_overflow)?;
        for (code, counts) in &other.countries {
            if let Some(existing) = self.countries.get_mut(code) {
                existing.merge(counts)?;
            } else if self.countries.len() < MAX_COUNTRIES {
                self.countries.insert(code.clone(), counts.clone());
            } else {
                self.country_overflow = add(self.country_overflow, counts.requests)?;
                self.incomplete = true;
            }
        }
        self.auth_failures = add(self.auth_failures, other.auth_failures)?;
        self.auth_sources.merge(&other.auth_sources)?;
        self.auth_paths.merge(&other.auth_paths)?;
        self.unique_auth_sources.merge(&other.unique_auth_sources)?;
        self.auth_successes = add(self.auth_successes, other.auth_successes)?;
        self.auth_success_sources
            .merge(&other.auth_success_sources)?;
        if let Some(other_decoy) = &other.decoy_activity {
            self.decoy_activity
                .get_or_insert_with(DecoyActivity::default)
                .merge(other_decoy)?;
        }
        for (status, count) in &other.upstream_statuses {
            *self.upstream_statuses.entry(*status).or_default() = add(
                self.upstream_statuses.get(status).copied().unwrap_or(0),
                *count,
            )?;
        }
        for (reason, latency) in &other.reason_latency {
            self.reason_latency
                .entry(*reason)
                .or_default()
                .merge(latency)?;
        }
        self.sources.merge(&other.sources)?;
        self.paths.merge(&other.paths)?;
        self.unique_sources.merge(&other.unique_sources)?;
        self.unique_paths.merge(&other.unique_paths)?;
        self.unique_credentials.merge(&other.unique_credentials)?;
        for (kind, count) in &other.operations {
            *self.operations.entry(*kind).or_default() =
                add(self.operations.get(kind).copied().unwrap_or(0), *count)?;
        }
        if other.state.as_ref().is_some_and(|other| {
            self.state
                .as_ref()
                .is_none_or(|old| other.observed_at_ms >= old.observed_at_ms)
        }) {
            self.state = other.state.clone();
        }
        Ok(())
    }
    /// Drop up to `count` bounded optional detail entries in one batch.
    pub fn shrink_by(&mut self, count: usize) -> usize {
        let mut dropped = 0;
        for _ in 0..count {
            if !self.shrink() {
                break;
            }
            dropped += 1;
        }
        dropped
    }

    /// Drop bounded optional detail to meet the enclosing record budget; counts remain explicit.
    pub fn shrink(&mut self) -> bool {
        if !self.dimensions.is_empty() {
            let index = self
                .dimensions
                .iter()
                .enumerate()
                .min_by_key(|(_, value)| {
                    (
                        match value.kind {
                            DimensionKind::Rule => 0,
                            DimensionKind::Category => 1,
                            DimensionKind::AttackClass => 2,
                            DimensionKind::Site => 3,
                        },
                        value.counts.weight(),
                    )
                })
                .map_or(0, |(index, _)| index);
            self.dimensions.swap_remove(index);
        } else if let Some(entry) = self.paths.entries.pop() {
            self.paths.omitted_upper_bound = self.paths.omitted_upper_bound.max(entry.estimate);
        } else if let Some(entry) = self.sources.entries.pop() {
            self.sources.omitted_upper_bound = self.sources.omitted_upper_bound.max(entry.estimate);
        } else if let Some(key) = self.upstream_statuses.keys().next_back().copied() {
            self.upstream_statuses.remove(&key);
        } else if let Some(key) = self.reason_latency.keys().next_back().copied() {
            self.reason_latency.remove(&key);
        } else if let Some((code, counts)) = self
            .countries
            .iter()
            .min_by_key(|(_, counts)| counts.requests)
            .map(|(code, counts)| (code.clone(), counts.clone()))
        {
            self.countries.remove(&code);
            self.country_overflow = self.country_overflow.saturating_add(counts.requests);
        } else if let Some(entry) = self
            .decoy_activity
            .as_mut()
            .and_then(|activity| activity.pivot_sources.entries.pop())
        {
            if let Some(activity) = &mut self.decoy_activity {
                activity.pivot_sources.omitted_upper_bound = activity
                    .pivot_sources
                    .omitted_upper_bound
                    .max(entry.estimate);
            }
        } else if let Some(entry) = self
            .decoy_activity
            .as_mut()
            .and_then(|activity| activity.adaptive_sources.entries.pop())
        {
            if let Some(activity) = &mut self.decoy_activity {
                activity.adaptive_sources.omitted_upper_bound = activity
                    .adaptive_sources
                    .omitted_upper_bound
                    .max(entry.estimate);
            }
        } else if let Some(entry) = self.auth_paths.entries.pop() {
            self.auth_paths.omitted_upper_bound =
                self.auth_paths.omitted_upper_bound.max(entry.estimate);
        } else if let Some(entry) = self.auth_sources.entries.pop() {
            self.auth_sources.omitted_upper_bound =
                self.auth_sources.omitted_upper_bound.max(entry.estimate);
        } else if let Some(entry) = self.auth_success_sources.entries.pop() {
            self.auth_success_sources.omitted_upper_bound = self
                .auth_success_sources
                .omitted_upper_bound
                .max(entry.estimate);
        } else {
            return false;
        }
        self.export_omissions = self.export_omissions.saturating_add(1);
        self.incomplete = true;
        true
    }
    pub fn validate(&self) -> Result<(), Error> {
        if !(1..=4).contains(&self.version)
            || self.dimensions.len() > MAX_DIMENSIONS
            || self.countries.len() > MAX_COUNTRIES
            || self.countries.iter().any(|(code, counts)| {
                code.len() != 2
                    || !code.bytes().all(|byte| byte.is_ascii_uppercase())
                    || counts.validate().is_err()
            })
            || self.upstream_statuses.len() > 500
            || self
                .upstream_statuses
                .keys()
                .any(|status| !(100..=599).contains(status))
            || self.reason_latency.len() > RejectionReason::ALL.len()
            || self.operations.len() > 11
        {
            return Err(Error::Invalid("invalid supplementary measurements"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for value in &self.dimensions {
            hash_id(&value.id)?;
            safe_text(&value.label, 96)?;
            if !seen.insert((value.kind, &value.id, value.phase as u8)) {
                return Err(Error::Invalid("duplicate measurement dimension"));
            }
            value.counts.latency.validate()?;
        }
        for value in self.reason_latency.values() {
            value.validate()?;
        }
        if self.auth_failures > self.completed_requests
            || !ranking_fits(&self.auth_sources, self.auth_failures)
            || !ranking_fits(&self.auth_paths, self.auth_failures)
        {
            return Err(Error::Invalid(
                "invalid authentication-failure measurements",
            ));
        }
        if self.auth_successes > self.completed_requests
            || !ranking_fits(&self.auth_success_sources, self.auth_successes)
        {
            return Err(Error::Invalid(
                "invalid authentication-success measurements",
            ));
        }
        self.auth_sources.validate()?;
        self.auth_paths.validate()?;
        self.unique_auth_sources.validate()?;
        self.auth_success_sources.validate()?;
        if let Some(activity) = &self.decoy_activity {
            activity.validate()?;
        }
        self.sources.validate()?;
        self.paths.validate()?;
        self.unique_sources.validate()?;
        self.unique_paths.validate()?;
        self.unique_credentials.validate()?;
        if let Some(state) = &self.state {
            super::model::identifier(&state.generation, 128)?;
            if !state.configuration_id.is_empty() {
                hash_id(&state.configuration_id)?;
            }
            super::model::timestamp(state.observed_at_ms)?;
            if state.operation_totals.len() > 11 || state.last_operations.len() > 11 {
                return Err(Error::Invalid("invalid operational counters"));
            }
            for at in state
                .last_operations
                .values()
                .copied()
                .chain(state.certificate_last_success_ms)
                .chain(state.rules_last_success_ms)
            {
                super::model::timestamp(at)?;
                if at > state.observed_at_ms {
                    return Err(Error::Invalid("operational timestamp exceeds observation"));
                }
            }
            if let Some(at) = state.certificate_expires_at_ms {
                super::model::timestamp(at)?;
            }
        }
        Ok(())
    }
}

fn ranking_fits(ranking: &Ranking, total: u64) -> bool {
    ranking.omitted_upper_bound <= total
        && ranking
            .entries
            .iter()
            .map(|entry| entry.estimate)
            .try_fold(0_u64, u64::checked_add)
            .is_some_and(|sum| sum <= total)
}

fn hash_id(value: &str) -> Result<(), Error> {
    if value.len() != 32 || !value.bytes().all(|ch| ch.is_ascii_hexdigit()) {
        Err(Error::Invalid("invalid supplementary identity"))
    } else {
        Ok(())
    }
}

pub fn identity(value: &str) -> String {
    digest(&SHA256, value.as_bytes()).as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
pub fn label(value: &str, max: usize) -> String {
    if crate::decoy::log_path(value) != value {
        return "[redacted]".into();
    }
    value
        .chars()
        .filter(|ch| !ch.is_control())
        .scan(0, |size, ch| {
            *size += ch.len_utf8();
            (*size <= max).then_some(ch)
        })
        .collect()
}
fn safe_text(value: &str, max: usize) -> Result<(), Error> {
    if value.len() > max
        || value.chars().any(char::is_control)
        || crate::decoy::log_path(value) != value
    {
        Err(Error::Invalid("invalid supplementary text"))
    } else {
        Ok(())
    }
}
fn add(a: u64, b: u64) -> Result<u64, Error> {
    a.checked_add(b)
        .ok_or(Error::Invalid("supplementary measurement overflow"))
}
fn minimum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
fn maximum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_merges_weights_and_exact_extrema_and_rejects_impossible_sums() {
        let mut a = LatencyMeasurements::default();
        for micros in [1, 1, 1] {
            a.record(micros);
        }
        let mut b = LatencyMeasurements::default();
        b.record(101);
        a.merge(&b).unwrap();
        assert_eq!(
            (a.count, a.sum_us, a.min_us, a.max_us),
            (4, 104, Some(1), Some(101))
        );
        assert_eq!(a.mean_us(), Some(26.0));
        a.validate().unwrap();
        a.sum_us = 0;
        assert!(a.validate().is_err());
    }

    #[test]
    fn every_rejection_reason_fits_the_supplementary_latency_map() {
        let mut values = AdditionalMeasurements::measured();
        for reason in RejectionReason::ALL {
            let mut latency = LatencyMeasurements::default();
            latency.record(1);
            values.reason_latency.insert(reason, latency);
        }
        assert_eq!(values.reason_latency.len(), RejectionReason::ALL.len());
        values.validate().unwrap();
    }

    #[test]
    fn distinct_sketch_unions_repeated_values_instead_of_adding_estimates() {
        let mut a = DistinctSketch::default();
        let mut b = DistinctSketch::default();
        let mut all = DistinctSketch::default();
        for index in 0_u64..10_000 {
            all.insert("test", &index.to_be_bytes());
            if index < 7_000 {
                a.insert("test", &index.to_be_bytes());
            }
            if index >= 3_000 {
                b.insert("test", &index.to_be_bytes());
            }
        }
        a.merge(&b).unwrap();
        assert_eq!(a, all);
        a.merge(&all).unwrap();
        assert_eq!(a, all);
        assert!((a.estimate().unwrap() / 10_000.0 - 1.0).abs() < 3.0 * a.relative_standard_error());
        assert_eq!(DistinctSketch::default().estimate(), Some(0.0));
    }

    #[test]
    fn ranking_bounds_survive_replacements_truncation_and_multilevel_merge() {
        let mut exact = BTreeMap::<String, u64>::new();
        let mut combined = Ranking::default();
        for partition in 0..17 {
            let mut rank = Ranking::default();
            for index in 0..1000 {
                let key = if index % 3 == 0 {
                    "dominant".into()
                } else {
                    format!("key-{}", (index * 17 + partition) % 137)
                };
                *exact.entry(key.clone()).or_default() += 1;
                rank.record(&key, index % 2 == 0, index % 5 == 0);
            }
            // Simulate optional export trimming before the next aggregation layer.
            if partition % 2 == 0 {
                let removed = rank.entries.pop().unwrap();
                rank.omitted_upper_bound = rank.omitted_upper_bound.max(removed.estimate);
            }
            combined.merge(&rank).unwrap();
            combined.validate().unwrap();
            for entry in &combined.entries {
                let count = exact[&entry.key];
                assert!(
                    entry.estimate - entry.error <= count && count <= entry.estimate,
                    "{entry:?}: {count}"
                );
                assert!(entry.observed_rejected <= count && entry.observed_logged <= count);
            }
            for (key, count) in &exact {
                if !combined.entries.iter().any(|entry| &entry.key == key) {
                    assert!(*count <= combined.omitted_upper_bound);
                }
            }
        }
        assert_eq!(combined.entries[0].key, "dominant");
    }

    #[test]
    fn authentication_measurements_merge_keep_the_newest_version_and_survive_shrink() {
        let mut first = AdditionalMeasurements::measured();
        first.completed_requests = 3;
        first.auth_failures = 2;
        first.auth_sources.record("203.0.113.7", false, false);
        first.auth_sources.record("203.0.113.7", false, false);
        first.auth_paths.record("/login", false, false);
        first.auth_paths.record("/login", false, false);
        first
            .unique_auth_sources
            .insert("auth-source-ip-v1", b"203.0.113.7");
        first.validate().unwrap();

        let mut second = AdditionalMeasurements::measured();
        second.completed_requests = 2;
        second.auth_failures = 1;
        second.auth_sources.record("198.51.100.9", false, false);
        second.auth_paths.record("/oauth/token", false, false);
        second
            .unique_auth_sources
            .insert("auth-source-ip-v1", b"198.51.100.9");
        second.validate().unwrap();

        first.merge(&second).unwrap();
        first.validate().unwrap();
        assert_eq!(first.version, 4);
        assert_eq!(first.auth_failures, 3);
        assert_eq!(first.auth_sources.entries.len(), 2);
        assert_eq!(first.auth_paths.entries.len(), 2);
        assert!(first.unique_auth_sources.estimate().unwrap() >= 1.5);

        while first.shrink() {}
        first.validate().unwrap();
        assert_eq!(first.auth_failures, 3);
        assert!(first.auth_sources.entries.is_empty());
        assert!(first.auth_sources.omitted_upper_bound > 0);
    }

    #[test]
    fn country_counts_merge_validate_and_bound() {
        let mut values = AdditionalMeasurements::measured();
        values.country("JP", false).unwrap();
        values.country("JP", true).unwrap();
        values.country("US", false).unwrap();
        assert_eq!(values.countries["JP"].requests, 2);
        assert_eq!(values.countries["JP"].rejected, 1);
        assert_eq!(values.countries["US"].requests, 1);

        let mut other = AdditionalMeasurements::measured();
        other.country("JP", true).unwrap();
        values.merge(&other).unwrap();
        assert_eq!(values.countries["JP"].requests, 3);
        assert_eq!(values.countries["JP"].rejected, 2);
        values.validate().unwrap();

        for index in 0..=MAX_COUNTRIES {
            let code = format!(
                "{}{}",
                char::from(b'A' + (index / 26) as u8),
                char::from(b'A' + (index % 26) as u8)
            );
            values.country(&code, false).unwrap();
        }
        assert_eq!(values.countries.len(), MAX_COUNTRIES);
        assert!(values.country_overflow > 0);
        assert!(values.incomplete);
        values.validate().unwrap();
        assert!(values.shrink());
        assert_eq!(values.countries.len(), MAX_COUNTRIES - 1);
    }

    #[test]
    fn dimension_quotas_protect_sites_and_report_missing_detail() {
        let mut values = AdditionalMeasurements::measured();
        for index in 0..200 {
            values
                .dimension(DimensionMeasurements {
                    kind: DimensionKind::Rule,
                    id: identity(&index.to_string()),
                    label: index.to_string(),
                    phase: super::super::model::Phase::Request,
                    counts: DimensionCounts {
                        log_matches: 1,
                        ..DimensionCounts::default()
                    },
                })
                .unwrap();
        }
        values
            .dimension(DimensionMeasurements {
                kind: DimensionKind::Site,
                id: identity("blog"),
                label: "blog".into(),
                phase: super::super::model::Phase::Request,
                counts: DimensionCounts {
                    requests: 1,
                    ..DimensionCounts::default()
                },
            })
            .unwrap();
        assert_eq!(values.dimensions.len(), 57);
        assert_eq!(values.dimension_overflow, 144);
        assert!(values.incomplete);
        values.validate().unwrap();
        assert!(values.shrink());
        assert_eq!(values.export_omissions, 1);
        assert!(
            values
                .dimensions
                .iter()
                .any(|value| value.kind == DimensionKind::Site)
        );
    }

    #[test]
    fn authentication_success_measurements_merge_validate_and_shrink() {
        let mut first = AdditionalMeasurements::measured();
        first.completed_requests = 3;
        first.auth_successes = 3;
        first
            .auth_success_sources
            .record("203.0.113.7", false, false);
        first
            .auth_success_sources
            .record("203.0.113.7", false, false);
        first
            .auth_success_sources
            .record("198.51.100.9", false, false);
        first.validate().unwrap();
        assert_eq!(first.version, 4);

        let mut second = AdditionalMeasurements::measured();
        second.completed_requests = 2;
        second.auth_successes = 1;
        second
            .auth_success_sources
            .record("203.0.113.7", false, false);
        second.validate().unwrap();

        first.merge(&second).unwrap();
        first.validate().unwrap();
        assert_eq!(first.auth_successes, 4);
        let entry = first
            .auth_success_sources
            .entries
            .iter()
            .find(|entry| entry.key == "203.0.113.7")
            .expect("merged success source");
        assert_eq!(entry.estimate, 3);

        while first.shrink() {}
        first.validate().unwrap();
        assert!(first.auth_success_sources.entries.is_empty());
        assert!(first.auth_success_sources.omitted_upper_bound > 0);
    }

    #[test]
    fn authentication_success_counts_are_bounded_by_completed_requests() {
        let mut values = AdditionalMeasurements::measured();
        values.completed_requests = 1;
        values.auth_successes = 2;
        assert!(values.validate().is_err());

        let mut values = AdditionalMeasurements::measured();
        values.completed_requests = 1;
        values.auth_successes = 1;
        values
            .auth_success_sources
            .record("203.0.113.7", false, false);
        values
            .auth_success_sources
            .record("198.51.100.9", false, false);
        assert!(values.validate().is_err());
    }

    #[test]
    fn version_two_measurements_still_parse_without_success_fields() {
        let mut value = serde_json::to_value(AdditionalMeasurements::measured()).expect("encode");
        let object = value.as_object_mut().expect("object");
        object.insert("version".to_owned(), 2.into());
        object.remove("auth_successes");
        object.remove("auth_success_sources");
        let parsed: AdditionalMeasurements = serde_json::from_value(value).expect("decode");
        parsed.validate().expect("valid version 2");
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.auth_successes, 0);
        assert!(parsed.auth_success_sources.entries.is_empty());
    }

    #[test]
    fn retired_rule_operations_are_skipped_while_unknown_keys_fail() {
        let mut additional = AdditionalMeasurements::measured();
        additional.operations.insert(Operation::ReloadSuccess, 2);
        additional.state = Some(OperationalState {
            generation: "gen-1".to_owned(),
            observed_at_ms: 1_700_000_000_000,
            operation_totals: BTreeMap::from([(Operation::ReloadSuccess, 2)]),
            last_operations: BTreeMap::from([(Operation::ReloadSuccess, 1_700_000_000_000)]),
            ..OperationalState::default()
        });
        let mut value = serde_json::to_value(&additional).expect("encode");
        let retired = [
            "rules_applied",
            "rules_unchanged",
            "rules_failure",
            "rules_incompatible",
            "rules_signature_failure",
            "rules_check_started",
        ];
        for key in retired {
            value["operations"][key] = 3.into();
            value["state"]["operation_totals"][key] = 9.into();
            value["state"]["last_operations"][key] = 1_700_000_000_000u64.into();
        }
        let parsed: AdditionalMeasurements = serde_json::from_value(value.clone()).expect("decode");
        parsed.validate().expect("valid after dropping retired");
        assert_eq!(parsed.operations.len(), 1);
        assert_eq!(parsed.operations[&Operation::ReloadSuccess], 2);
        let state = parsed.state.as_ref().expect("state");
        assert_eq!(state.operation_totals.len(), 1);
        assert_eq!(state.last_operations.len(), 1);

        let mut bad_type = value.clone();
        bad_type["operations"]["rules_applied"] = "not-a-number".into();
        assert!(serde_json::from_value::<AdditionalMeasurements>(bad_type).is_err());

        let mut unknown = value;
        unknown["operations"]["unexpected_operation"] = 1.into();
        assert!(serde_json::from_value::<AdditionalMeasurements>(unknown).is_err());
    }
}
