use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const COUPLING_ENGAGED: usize = 0;
pub(crate) const COUPLING_GRAVITY_THROTTLED: usize = 1;
pub(crate) const COUPLING_GRAVITY_DETECTED: usize = 2;
pub(crate) const COUPLING_SEQUENCE_SCORED: usize = 3;
pub(crate) const COUPLING_ADMIN_LOCKED: usize = 4;
pub(crate) const COUPLING_ADMIN_DETECTED: usize = 5;
pub(crate) const COUPLING_FAST_BANNED: usize = 6;
pub(crate) const COUPLING_FAST_BAN_DETECTED: usize = 7;
pub(crate) const COUPLING_ORACLE_DEGRADED: usize = 8;

pub(crate) const STEERING_MILESTONE_1: usize = 0;
pub(crate) const STEERING_MILESTONE_2: usize = 1;
pub(crate) const STEERING_MILESTONE_3: usize = 2;
pub(crate) const STEERING_ARTIFACT: usize = 3;
pub(crate) const STEERING_DETERRENCE: usize = 4;

pub(crate) const MCP_DISCOVERY: usize = 0;
pub(crate) const MCP_INITIALIZE: usize = 1;
pub(crate) const MCP_TOOLS_LIST: usize = 2;
pub(crate) const MCP_RESOURCES: usize = 3;
pub(crate) const MCP_TOOL_CALL: usize = 4;
pub(crate) const MCP_TOOL_EXPLOIT: usize = 5;

pub(crate) const SHADOW_CAPTURE: usize = 0;
pub(crate) const SHADOW_LOGIN: usize = 1;
pub(crate) const SHADOW_MFA: usize = 2;
pub(crate) const SHADOW_DASHBOARD: usize = 3;
pub(crate) const SHADOW_CONSOLE: usize = 4;
pub(crate) const SHADOW_SQL: usize = 5;
pub(crate) const SHADOW_VERIFY: usize = 6;

pub(crate) const CHALLENGE_STAGE_1: usize = 0;
pub(crate) const CHALLENGE_STAGE_2: usize = 1;
pub(crate) const CHALLENGE_STAGE_3_DRIFT: usize = 2;
pub(crate) const CHALLENGE_CHEAT_OVERRIDE: usize = 3;
pub(crate) const CHALLENGE_CHEAT_SQLI: usize = 4;
pub(crate) const CHALLENGE_CHEAT_SSTI: usize = 5;
pub(crate) const CHALLENGE_CHEAT_JWT: usize = 6;

#[derive(Debug, Default)]
pub struct Metrics {
    pub responses: [AtomicU64; 3],
    /// family, ghost, discovery, docs, beacon, webhook
    pub scatter: [AtomicU64; 6],
    /// entry, page, access, rejected
    pub trail: [AtomicU64; 4],
    /// sink, export
    pub mirage: [AtomicU64; 2],
    /// jwt-probe, jwt-adapt, jwt-grant, jwt-use, sqli-error, sqli-boolean, sqli-union,
    /// ssti-eval, ssti-sandbox, idor-read, idor-miss
    pub phantom: [AtomicU64; 11],
    /// engaged, gravity-throttled, gravity-detected, sequence-scored, admin-locked,
    /// admin-detected, fast-banned, fast-ban-detected, oracle-degraded
    pub coupling: [AtomicU64; 9],
    /// milestone-1, milestone-2, milestone-3, artifact, deterrence
    pub steering: [AtomicU64; 5],
    /// discovery, initialize, tools-list, resources, tool-call, tool-exploit
    pub mcp: [AtomicU64; 6],
    /// capture, login, mfa, dashboard, console, sql, verify
    pub shadow: [AtomicU64; 7],
    /// stage-1, stage-2, stage-3-drift, cheat-override, cheat-sqli, cheat-ssti, cheat-jwt
    pub challenge: [AtomicU64; 7],
    /// blind, scripted, adaptive
    pub adaptivity: [AtomicU64; 3],
    pub last_issued: AtomicU64,
    pub last_reuse: AtomicU64,
    pub issued: AtomicU64,
    pub reuse: [AtomicU64; 2],
    pub blocked: AtomicU64,
    pub detected: AtomicU64,
    pub occurrence_blocked: AtomicU64,
    pub limited: [AtomicU64; 5],
    pub incomplete: [AtomicU64; 7],
    pub invalid: [AtomicU64; 4],
    pub errors: AtomicU64,
    pub suppressed: [AtomicU64; 3],
    /// Cumulative observed decoy session dwell time in milliseconds.
    pub dwell_ms: AtomicU64,
    /// Cumulative inter-request turns with a `>= 1s` pause inside active decoy sessions.
    pub paced_turns: AtomicU64,
    /// Cumulative canary rewards or elevation grants unlocked across decoy surfaces.
    pub rewards_unlocked: AtomicU64,
}

pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Metrics {
    pub(crate) fn render(&self, out: &mut String) {
        for (name, label, values, counters) in [
            (
                "scatter",
                "kind",
                &["family", "ghost", "discovery", "docs", "beacon", "webhook"][..],
                &self.scatter[..],
            ),
            (
                "trail",
                "kind",
                &["entry", "page", "access", "rejected"][..],
                &self.trail[..],
            ),
            ("mirage", "route", &["sink", "export"][..], &self.mirage[..]),
            (
                "phantom",
                "kind",
                &[
                    "jwt-probe",
                    "jwt-adapt",
                    "jwt-grant",
                    "jwt-use",
                    "sqli-error",
                    "sqli-boolean",
                    "sqli-union",
                    "ssti-eval",
                    "ssti-sandbox",
                    "idor-read",
                    "idor-miss",
                ][..],
                &self.phantom[..],
            ),
            (
                "coupling",
                "action",
                &[
                    "engaged",
                    "gravity-throttled",
                    "gravity-detected",
                    "sequence-scored",
                    "admin-locked",
                    "admin-detected",
                    "fast-banned",
                    "fast-ban-detected",
                    "oracle-degraded",
                ][..],
                &self.coupling[..],
            ),
            (
                "steering",
                "kind",
                &[
                    "milestone-1",
                    "milestone-2",
                    "milestone-3",
                    "artifact",
                    "deterrence",
                ][..],
                &self.steering[..],
            ),
            (
                "mcp",
                "kind",
                &[
                    "discovery",
                    "initialize",
                    "tools-list",
                    "resources",
                    "tool-call",
                    "tool-exploit",
                ][..],
                &self.mcp[..],
            ),
            (
                "shadow",
                "stage",
                &[
                    "capture",
                    "login",
                    "mfa",
                    "dashboard",
                    "console",
                    "sql",
                    "verify",
                ][..],
                &self.shadow[..],
            ),
            (
                "challenge",
                "kind",
                &[
                    "stage-1",
                    "stage-2",
                    "stage-3-drift",
                    "cheat-override",
                    "cheat-sqli",
                    "cheat-ssti",
                    "cheat-jwt",
                ][..],
                &self.challenge[..],
            ),
            (
                "adaptivity",
                "tier",
                &["blind", "scripted", "adaptive"][..],
                &self.adaptivity[..],
            ),
            (
                "responses",
                "kind",
                &["trap", "sink", "fallback"][..],
                &self.responses[..],
            ),
            (
                "reuse",
                "context",
                &["credential", "occurrence"][..],
                &self.reuse[..],
            ),
            (
                "limited",
                "reason",
                &[
                    "global-issuance",
                    "source-issuance",
                    "tracking",
                    "verification",
                    "inspection",
                ][..],
                &self.limited[..],
            ),
            (
                "scan_incomplete",
                "reason",
                &[
                    "bytes",
                    "candidates",
                    "body-prefix",
                    "encoding",
                    "verification",
                    "ambiguous",
                    "inspection",
                ][..],
                &self.incomplete[..],
            ),
            (
                "invalid_tokens",
                "reason",
                &["syntax", "mac", "expired", "scope"][..],
                &self.invalid[..],
            ),
            (
                "logs_suppressed",
                "event",
                &["issued", "reuse", "error"][..],
                &self.suppressed[..],
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP kunato_decoy_{name}_total Bounded decoy {name} events.\n# TYPE kunato_decoy_{name}_total counter"
            );
            for (value, count) in values.iter().zip(counters) {
                let _ = writeln!(
                    out,
                    "kunato_decoy_{name}_total{{{label}=\"{value}\"}} {}",
                    count.load(Ordering::Relaxed)
                );
            }
        }
        for (name, count) in [
            ("tokens_issued", &self.issued),
            ("blocked", &self.blocked),
            ("detected", &self.detected),
            ("occurrence_blocked", &self.occurrence_blocked),
            ("token_errors", &self.errors),
            ("dwell_milliseconds", &self.dwell_ms),
            ("paced_turns", &self.paced_turns),
            ("rewards_unlocked", &self.rewards_unlocked),
        ] {
            let _ = writeln!(
                out,
                "# HELP kunato_decoy_{name}_total Bounded decoy {name} events.\n# TYPE kunato_decoy_{name}_total counter\nkunato_decoy_{name}_total {}",
                count.load(Ordering::Relaxed)
            );
        }
        for (name, help, value) in [
            (
                "last_issued",
                "Unix time of the last decoy credential issued.",
                self.last_issued.load(Ordering::Relaxed),
            ),
            (
                "last_reuse",
                "Unix time of the last verified decoy credential use.",
                self.last_reuse.load(Ordering::Relaxed),
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP kunato_decoy_{name}_timestamp_seconds {help}\n# TYPE kunato_decoy_{name}_timestamp_seconds gauge\nkunato_decoy_{name}_timestamp_seconds {value}"
            );
        }
    }
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
