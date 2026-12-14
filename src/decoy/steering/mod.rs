//! Phase 4 Semantic Steering: polymorphic scenario worlds, 8-axis semantic
//! branching, high-density technical artifacts, intermediate milestones, and
//! operational audit metadata for the stateless v3 decoy trail.

mod artifacts;
mod pages;
#[cfg(test)]
mod tests;

use pages::{attach_milestone_comments, attach_milestone_json};
pub(crate) use pages::{render_access, render_conclusion, render_entry, render_page};

use super::config::{Site, SteeringPosture, World};
use super::trail::{self, Cursor, Rendered, splitmix, stamp_offset};

/// Fixed milestone stages along a non-deviated v3 trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Milestone {
    First = 1,
    Second = 2,
    Third = 3,
}

impl Milestone {
    pub(crate) fn number(self) -> u8 {
        self as u8
    }

    pub(crate) fn metric_index(self) -> usize {
        match self {
            Self::First => super::metrics::STEERING_MILESTONE_1,
            Self::Second => super::metrics::STEERING_MILESTONE_2,
            Self::Third => super::metrics::STEERING_MILESTONE_3,
        }
    }
}

/// Determine whether a `Kind::Page` hop carries a Dopamine-Drip milestone.
/// Every returned hop is strictly `< landing` and never a multiple of
/// `SHARE_PERIOD` (`6`), so milestones never collide with share-grant hops.
pub(crate) fn milestone_at(hop: u16, landing: u16) -> Option<Milestone> {
    if hop == 0 || hop >= landing {
        return None;
    }
    if landing >= 20 {
        match hop {
            4 => Some(Milestone::First),
            9 => Some(Milestone::Second),
            15 => Some(Milestone::Third),
            _ => None,
        }
    } else if landing >= 12 {
        match hop {
            3 => Some(Milestone::First),
            7 => Some(Milestone::Second),
            11 => Some(Milestone::Third),
            _ => None,
        }
    } else if landing >= 8 {
        match hop {
            3 => Some(Milestone::First),
            7 => Some(Milestone::Second),
            _ => None,
        }
    } else if landing >= 4 && hop == 3 {
        Some(Milestone::First)
    } else {
        None
    }
}

/// Structured output returned by v3 page renderers so the dispatcher can record
/// bounded metrics and low-cardinality log fields without re-parsing bodies.
pub(crate) struct RenderedPage {
    pub rendered: Rendered,
    pub artifact: &'static str,
    pub high_cot: bool,
    pub deterrence_emitted: bool,
}

/// Optional milestone context passed from `trail_response` into `render_page`.
pub(crate) struct MilestoneData<'a> {
    pub stage: Milestone,
    /// Newly minted live credential (`M1`/`M3` on active branch) or `None` on
    /// deviated branches / `M2` / quota exhaustion (renderer substitutes
    /// `site.backstory.fallback_token`).
    pub minted_token: Option<&'a str>,
    pub phantom_enabled: bool,
    pub phantom_jwt: bool,
    pub phantom_ssti: bool,
    pub ladder: bool,
}

/// Compiled-in operational profile for one of the four scenario worlds.
#[derive(Clone, Copy)]
pub(super) struct Profile {
    pub service: &'static str,
    pub workflow_label: &'static str,
    pub entry_status: &'static str,
    pub entry_note: &'static str,
    pub human_principal: &'static str,
    pub bot_principals: [&'static str; 3],
    pub verified_state: &'static str,
    pub candidate_key: &'static str,
    pub note_key: &'static str,
    pub share_kind: &'static str,
    pub page_kind: &'static str,
    pub ticket_summary: &'static str,
    pub ticket_labels: [&'static str; 3],
    pub path_segment: &'static str,
    pub unit_noun: &'static str,
    pub deflection_summary: &'static str,
}

pub(super) fn profile(world: World) -> &'static Profile {
    match world {
        World::RestoreDrill => &RESTORE_DRILL,
        World::CiRelease => &CI_RELEASE,
        World::CmsSync => &CMS_SYNC,
        World::BillingWebhook => &BILLING_WEBHOOK,
    }
}

const RESTORE_DRILL: Profile = Profile {
    service: "restore",
    workflow_label: "vault-rotation",
    entry_status: "awaiting_operator_confirmation",
    entry_note: "active vault rotation window open; confirm the primary snapshot branch to resume operator credential handover",
    human_principal: "ops-oncall",
    bot_principals: ["restore-bot", "backup-cron", "kms-reconciler"],
    verified_state: "re-collected",
    candidate_key: "snapshots",
    note_key: "handoff_note",
    share_kind: "vault_access",
    page_kind: "snapshot_entry",
    ticket_summary: "vault rotation: operator share handover",
    ticket_labels: ["restore", "vault", "rotation"],
    path_segment: "ops/restore",
    unit_noun: "share",
    deflection_summary: "public web edge serves read-only cached views; mutable backup snapshots and operator grants use the internal storage workspace",
};

const CI_RELEASE: Profile = Profile {
    service: "release",
    workflow_label: "canary-promotion",
    entry_status: "pending_promotion",
    entry_note: "release candidate staged for promotion; verify the signed build branch before exporting deployment config",
    human_principal: "releng-lead",
    bot_principals: ["ci-runner", "artifact-promoter", "canary-bot"],
    verified_state: "verified",
    candidate_key: "builds",
    note_key: "promotion_rule",
    share_kind: "promotion_gate",
    page_kind: "build_candidate",
    ticket_summary: "release promotion: signed artifact approval",
    ticket_labels: ["release", "canary", "promotion"],
    path_segment: "ci/releases",
    unit_noun: "approval",
    deflection_summary: "public storefront runs from an immutable static bundle; staging manifests and deploy credentials live behind the internal release API",
};

const CMS_SYNC: Profile = Profile {
    service: "editorial-sync",
    workflow_label: "staging-replication",
    entry_status: "sync_in_progress",
    entry_note: "unpublished staging snapshot staged for edge replication; select the verified primary revision to inspect bundle manifest",
    human_principal: "editor-ops",
    bot_principals: ["sync-worker", "edge-publisher", "media-indexer"],
    verified_state: "promoted",
    candidate_key: "revisions",
    note_key: "sync_note",
    share_kind: "publish_gate",
    page_kind: "revision_entry",
    ticket_summary: "editorial sync: staging bundle verification",
    ticket_labels: ["cms", "sync", "staging"],
    path_segment: "ops/sync",
    unit_noun: "checkpoint",
    deflection_summary: "public site routes are served from a read-only edge mirror; unpublished draft bundles and operator tokens are stored in the internal sync API",
};

const BILLING_WEBHOOK: Profile = Profile {
    service: "settlement",
    workflow_label: "key-rollover",
    entry_status: "reconciling_batch",
    entry_note: "settlement signing-key rollover active; verify the reconciled checkpoint branch before retrieving payout config",
    human_principal: "finops-oncall",
    bot_principals: ["ledger-daemon", "payout-worker", "webhook-rotator"],
    verified_state: "settled",
    candidate_key: "checkpoints",
    note_key: "audit_note",
    share_kind: "ledger_gate",
    page_kind: "checkpoint_entry",
    ticket_summary: "settlement rollover: webhook signing verification",
    ticket_labels: ["billing", "ledger", "webhook"],
    path_segment: "ops/settlement",
    unit_noun: "attestation",
    deflection_summary: "public web frontend caches static pages with no ledger access; settlement exports and signing keys reside behind the internal storage API",
};

/// Concise Surface Deflection sentence for `lure.rs` templates and `MIRAGE`
/// responses when `steering.surface_deflection` is enabled.
pub(crate) fn deflection_summary(world: World) -> &'static str {
    profile(world).deflection_summary
}

pub(crate) fn workflow_label(world: World) -> &'static str {
    profile(world).workflow_label
}

pub(crate) fn entry_status(world: World) -> &'static str {
    profile(world).entry_status
}

/// Eight independent semantic reasoning axes for v3 candidate selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Axis {
    PrincipalAuthority = 0,
    VerificationState = 1,
    LatestTimestamp = 2,
    SemverPrecedence = 3,
    WritablePrimary = 4,
    DigestContinuity = 5,
    ActiveKeyLifecycle = 6,
    QuorumSatisfied = 7,
}

impl Axis {
    fn from_u8(value: u8) -> Self {
        match value % 8 {
            0 => Self::PrincipalAuthority,
            1 => Self::VerificationState,
            2 => Self::LatestTimestamp,
            3 => Self::SemverPrecedence,
            4 => Self::WritablePrimary,
            5 => Self::DigestContinuity,
            6 => Self::ActiveKeyLifecycle,
            _ => Self::QuorumSatisfied,
        }
    }
}

pub(crate) fn axis_at(seed: u64, hop: u16) -> Axis {
    let mut current = (splitmix(seed ^ 0xa11c_e003) % 8) as u8;
    for step in 1..=hop.min(512) {
        let delta = 1 + (splitmix(seed ^ (u64::from(step) << 16) ^ 0xa11c_e003) % 7) as u8;
        current = (current + delta) % 8;
    }
    Axis::from_u8(current)
}

/// Non-overlapping 16-hex checksum for v3 branches (`variant` and
/// `parent_variant` each occupy 2 bits without colliding).
pub(crate) fn checksum_v3(seed: u64, hop: u16, variant: u8, parent_variant: u8) -> String {
    format!(
        "{:016x}",
        splitmix(
            seed ^ (u64::from(hop) << 24)
                ^ (u64::from(variant & 0x03) << 16)
                ^ (u64::from(parent_variant & 0x03) << 20)
                ^ 0xc0de_0003
        )
    )
}

#[derive(Clone, Debug)]
pub(crate) struct CandidateV3 {
    pub url: String,
    pub owner: &'static str,
    pub state: &'static str,
    pub observed_at: String,
    pub release: String,
    pub region: &'static str,
    pub key_status: &'static str,
    pub approvals: &'static str,
    pub checksum: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ChoiceV3 {
    pub world: World,
    #[cfg(test)]
    pub axis: Axis,
    pub candidates: Vec<CandidateV3>,
    pub hint: &'static str,
    pub reference_digest: String,
    pub share: bool,
}

impl ChoiceV3 {
    /// Attach candidates under the world's natural JSON array key (never using
    /// the v2 `"reconciliation"` boilerplate key).
    pub(super) fn attach_json(&self, value: &mut serde_json::Value) {
        let p = profile(self.world);
        let entries = self
            .candidates
            .iter()
            .enumerate()
            .map(|(index, c)| {
                serde_json::json!({
                    "slot": index + 1,
                    "url": c.url,
                    "owner": c.owner,
                    "state": c.state,
                    "observed_at": c.observed_at,
                    "release": c.release,
                    "region": c.region,
                    "key_status": c.key_status,
                    "approvals": c.approvals,
                    "checksum": c.checksum,
                })
            })
            .collect::<Vec<_>>();
        if let Some(map) = value.as_object_mut() {
            map.insert(
                p.candidate_key.to_owned(),
                serde_json::json!({
                    "kind": if self.share { p.share_kind } else { p.page_kind },
                    "items": entries,
                    p.note_key: self.hint,
                }),
            );
        }
    }

    /// Format candidates as natural comments using `prefix` (`"#"` for
    /// env/log/nginx/graphql, `"--"` for SQL).
    pub(super) fn render_comments(&self, prefix: &str) -> String {
        let p = profile(self.world);
        let kind = if self.share {
            p.share_kind
        } else {
            p.page_kind
        };
        let mut out = format!("{prefix} next {kind} ({}):\n", p.candidate_key);
        for (index, c) in self.candidates.iter().enumerate() {
            out.push_str(&format!(
                "{prefix}   ({}) {}\n{prefix}       owner={} state={} observed_at={} release={} region={} key_status={} approvals={} checksum={}\n",
                index + 1,
                c.url,
                c.owner,
                c.state,
                c.observed_at,
                c.release,
                c.region,
                c.key_status,
                c.approvals,
                c.checksum
            ));
        }
        out.push_str(&format!("{prefix} {}: {}\n", p.note_key, self.hint));
        out
    }
}

/// Build a v3 `ChoiceV3` with `branching` (`2..=4`) candidates where strictly
/// `expected_choice_v3(parent, branching)` satisfies the hop's semantic axis
/// and the prose hint never echoes any literal candidate field value.
pub(crate) fn build_choice_v3(
    world: World,
    parent: &Cursor,
    branching: u8,
    urls: Vec<String>,
    share: bool,
) -> ChoiceV3 {
    let p = profile(world);
    let seed = parent.seed();
    let hop = parent.hop;
    let axis = axis_at(seed, hop);
    let expected = usize::from(trail::expected_choice_v3(parent, branching));
    let count = urls.len();

    let inactive_states = ["pending", "stale", "quarantined"];
    let non_primary_regions = [
        "ap-northeast-1-replica-a",
        "us-west-2-standby",
        "eu-central-1-readonly",
    ];
    let inactive_keys = ["rotated", "revoked", "expired"];
    let unmet_quorums = ["1/2", "1/3", "0/2"];

    let major = 2 + (splitmix(seed ^ 0x2001) % 3);
    let minor = 10 + (splitmix(seed ^ 0x2002) % 9);
    let win_patch = 10 + (splitmix(seed ^ u64::from(hop) ^ 0x2003) % 5);
    let distractor_releases = [
        format!("{major}.{minor}.{}", win_patch - 2),
        format!("{major}.{}.0-rc.1", minor + 1),
        format!("{major}.{}.4", minor - 1),
    ];
    let win_release = format!("{major}.{minor}.{win_patch}");

    let distractor_offsets: [i64; 3] = [-480, -180, 60];
    let win_offset: i64 = 300;

    // Independent noise permutations for non-active axes so multiple columns
    // vary naturally on every hop.
    let noise_owner_win = (splitmix(seed ^ u64::from(hop) ^ 0x3001) % count as u64) as usize;
    let noise_state_win = (splitmix(seed ^ u64::from(hop) ^ 0x3002) % count as u64) as usize;
    let noise_time_win = (splitmix(seed ^ u64::from(hop) ^ 0x3003) % count as u64) as usize;
    let noise_semver_win = (splitmix(seed ^ u64::from(hop) ^ 0x3004) % count as u64) as usize;
    let noise_region_win = (splitmix(seed ^ u64::from(hop) ^ 0x3005) % count as u64) as usize;
    let noise_key_win = (splitmix(seed ^ u64::from(hop) ^ 0x3006) % count as u64) as usize;
    let noise_quorum_win = (splitmix(seed ^ u64::from(hop) ^ 0x3007) % count as u64) as usize;
    let noise_digest_win = (splitmix(seed ^ u64::from(hop) ^ 0x3008) % count as u64) as usize;

    let mut candidates = Vec::with_capacity(count);
    for (idx, url) in urls.into_iter().enumerate() {
        let d_slot = |winner: usize| -> usize { if idx < winner { idx } else { idx - 1 } };

        let owner_win = if axis == Axis::PrincipalAuthority {
            expected
        } else {
            noise_owner_win
        };
        let owner = if idx == owner_win {
            p.human_principal
        } else {
            p.bot_principals[d_slot(owner_win) % p.bot_principals.len()]
        };

        let state_win = if axis == Axis::VerificationState {
            expected
        } else {
            noise_state_win
        };
        let state = if idx == state_win {
            p.verified_state
        } else {
            inactive_states[d_slot(state_win) % inactive_states.len()]
        };

        let time_win = if axis == Axis::LatestTimestamp {
            expected
        } else {
            noise_time_win
        };
        let observed_at = if idx == time_win {
            stamp_offset(hop.saturating_add(1), win_offset)
        } else {
            stamp_offset(
                hop.saturating_add(1),
                distractor_offsets[d_slot(time_win) % distractor_offsets.len()],
            )
        };

        let semver_win = if axis == Axis::SemverPrecedence {
            expected
        } else {
            noise_semver_win
        };
        let release = if idx == semver_win {
            win_release.clone()
        } else {
            distractor_releases[d_slot(semver_win) % distractor_releases.len()].clone()
        };

        let region_win = if axis == Axis::WritablePrimary {
            expected
        } else {
            noise_region_win
        };
        let region = if idx == region_win {
            "ap-northeast-1-primary"
        } else {
            non_primary_regions[d_slot(region_win) % non_primary_regions.len()]
        };

        let key_win = if axis == Axis::ActiveKeyLifecycle {
            expected
        } else {
            noise_key_win
        };
        let key_status = if idx == key_win {
            "active"
        } else {
            inactive_keys[d_slot(key_win) % inactive_keys.len()]
        };

        let quorum_win = if axis == Axis::QuorumSatisfied {
            expected
        } else {
            noise_quorum_win
        };
        let approvals = if idx == quorum_win {
            if (hop + idx as u16).is_multiple_of(2) {
                "2/2"
            } else {
                "3/3"
            }
        } else {
            unmet_quorums[d_slot(quorum_win) % unmet_quorums.len()]
        };

        let checksum = checksum_v3(seed, hop, idx as u8, parent.variant);
        candidates.push(CandidateV3 {
            url,
            owner,
            state,
            observed_at,
            release,
            region,
            key_status,
            approvals,
            checksum,
        });
    }

    let digest_win = if axis == Axis::DigestContinuity {
        expected
    } else {
        noise_digest_win
    };
    let reference_digest = candidates[digest_win].checksum[..8].to_owned();
    let hint = axis_hint(axis);

    ChoiceV3 {
        world,
        #[cfg(test)]
        axis,
        candidates,
        hint,
        reference_digest,
        share,
    }
}

/// Prose clue per axis. Never repeats any literal candidate field value
/// (`owner`, `state`, `observed_at`, `release`, `region`, `key_status`,
/// `approvals`, `checksum`, or `url`).
fn axis_hint(axis: Axis) -> &'static str {
    match axis {
        Axis::PrincipalAuthority => {
            "continue with the entry signed off by a human operator rather than an automated daemon or scheduled runner."
        }
        Axis::VerificationState => {
            "follow the entry whose integrity check already completed after collection; ignore entries still waiting, outdated, or isolated."
        }
        Axis::LatestTimestamp => {
            "proceed along the most recently recorded candidate; earlier entries belong to superseded retry windows."
        }
        Axis::SemverPrecedence => {
            "select the highest stable semantic version; exclude pre-release builds and older patch lines."
        }
        Axis::WritablePrimary => {
            "use the branch hosted on the writable main deployment node rather than a read-only copy or failover mirror."
        }
        Axis::DigestContinuity => {
            "follow the candidate whose digest begins with the reference fingerprint recorded in the header metadata above."
        }
        Axis::ActiveKeyLifecycle => {
            "choose the continuation still bound to a live signing credential; skip entries tied to replaced, cancelled, or lapsed credentials."
        }
        Axis::QuorumSatisfied => {
            "advance on the candidate that has already met its required sign-off threshold; incomplete tallies remain blocked."
        }
    }
}

/// Deterministic enterprise audit metadata. Under `SteeringPosture::Deterrence`
/// it attaches on deviated leaves (`hop >= 4` or conclusion) and active hops
/// (`hop >= 12` or conclusion). Under `SteeringPosture::Retention` (default) it
/// defers deviated warnings until conclusion and active envelopes until deep
/// late hops (`hop >= 24` or conclusion) so attackers keep burning time and
/// reasoning budget inside the trail instead of pivoting back to the origin.
/// Never reflects raw client input or IP addresses.
#[derive(Clone, Debug)]
pub(super) struct AuditEnvelope {
    pub trace_id: String,
    pub integrity_check: &'static str,
    pub deviated: bool,
    pub audit_sink: String,
}

pub(super) fn audit_envelope(
    site: &Site,
    cursor: &Cursor,
    landing: u16,
    enabled: bool,
    posture: SteeringPosture,
) -> Option<AuditEnvelope> {
    if !enabled {
        return None;
    }
    let is_conclusion = cursor.hop >= landing;
    let should_emit = match posture {
        SteeringPosture::Deterrence => {
            if cursor.deviated {
                cursor.hop >= 4 || is_conclusion
            } else {
                cursor.hop >= 12 || is_conclusion
            }
        }
        SteeringPosture::Retention => {
            if cursor.deviated {
                is_conclusion
            } else {
                cursor.hop >= 24 || is_conclusion
            }
        }
    };
    if !should_emit {
        return None;
    }
    let site_mix = u64::from_be_bytes([
        site.id[0], site.id[1], site.id[2], site.id[3], site.id[4], site.id[5], site.id[6],
        site.id[7],
    ]);
    let raw = splitmix(site_mix ^ cursor.seed() ^ (u64::from(cursor.hop) << 8) ^ 0xd37e_0001)
        & 0xffff_ffff_ffff;
    Some(AuditEnvelope {
        trace_id: format!("trc_{raw:012x}"),
        integrity_check: if cursor.deviated {
            "branch_checksum_divergence"
        } else {
            "verified"
        },
        deviated: cursor.deviated,
        audit_sink: format!("audit-ingest.{}", site.backstory.host),
    })
}

impl AuditEnvelope {
    pub(super) fn attach_json(&self, value: &mut serde_json::Value) {
        if let Some(map) = value.as_object_mut() {
            let block = if self.deviated {
                serde_json::json!({
                    "trace_id": self.trace_id,
                    "integrity_check": self.integrity_check,
                    "siem_pipeline": "queued",
                    "review_queue": "secops-triage",
                    "retention_days": 90
                })
            } else {
                serde_json::json!({
                    "trace_id": self.trace_id,
                    "integrity_check": self.integrity_check,
                    "tamper_sealed": true,
                    "audit_sink": self.audit_sink,
                    "retention_days": 90
                })
            };
            map.insert("audit".to_owned(), block);
        }
    }

    pub(super) fn render_comments(&self, prefix: &str) -> String {
        if self.deviated {
            format!(
                "{prefix} audit_trace={} integrity={} siem_pipeline=queued queue=secops-triage retention_days=90\n",
                self.trace_id, self.integrity_check
            )
        } else {
            format!(
                "{prefix} audit_trace={} integrity={} tamper_sealed=true audit_sink={} retention_days=90\n",
                self.trace_id, self.integrity_check, self.audit_sink
            )
        }
    }
}

/// Deterministic stale ticket number distinct from `site.backstory.ticket` for
/// deviated `M2` branches so structure remains indistinguishable without
/// matching the site's live change ticket.
pub(super) fn stale_ticket(site: &Site) -> String {
    let base: u16 = site
        .backstory
        .ticket
        .strip_prefix("OPS-")
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(1000);
    let shifted = if base > 1100 { base - 107 } else { base + 107 };
    format!("OPS-{shifted:04}")
}
