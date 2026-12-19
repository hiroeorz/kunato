//! JSON encodings for the console HTTP API.

use serde_json::{Value, json};

use crate::config::Console;
use crate::console::HistoryPage;
use crate::console::asn::AsnLookup;
use crate::console::correlations::CorrelationPage;
use crate::console::edr::{EdrView, REPORT_DELAY_MS};
use crate::console::rdap::RdapLookup;
use crate::console::sessions::SessionPage;
use crate::console::writer::WriterState;
use crate::decoy::telemetry::AdaptivityTier;
use crate::geoip::GeoIp;

use super::super::runtime::LiveState;

/// Bounded encoded history page size.
pub const MAX_HISTORY_BYTES: usize = 4 * 1024 * 1024;
/// Bounded encoded correlation page size.
pub const MAX_CORRELATION_BYTES: usize = 1024 * 1024;
/// Bounded encoded deception-session page size.
pub const MAX_DECEPTION_BYTES: usize = 512 * 1024;
/// Bound for the EDR view. The view itself caps findings and notes; this is the
/// outer response guard.
pub const MAX_EDR_BYTES: usize = 1024 * 1024;
/// Bound for the IP-information response. It carries only the ASN record.
pub const MAX_IP_INFO_BYTES: usize = 4 * 1024;
/// Bound for the optional RDAP response.
pub const MAX_RDAP_BYTES: usize = 16 * 1024;
/// Maximum age before an embedded or external ASN database is reported as stale.
pub const ASN_STALE_MS: u64 = 45 * 24 * 60 * 60 * 1000;
/// Maximum forward clock skew tolerated before a future ASN build timestamp is
/// reported as stale rather than silently trusted indefinitely.
const ASN_MAX_FUTURE_SKEW_MS: u64 = 24 * 60 * 60 * 1000;

pub fn health(
    console: &Console,
    state: Option<&LiveState>,
    now_ms: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let collection = state.map(|state| collection_json(&state.health));
    let writer = state
        .and_then(|state| state.health.writer.as_ref())
        .map(writer_json);
    serde_json::to_vec(&json!({
        "version": 1,
        "now_ms": now_ms,
        "console": {
            "listen": console.listen.to_string(),
            "source": console.source.to_string(),
            "instance": console.instance,
            "tls": console.tls_enabled(),
            "auth": console.auth_enabled(),
            "remote": console.is_remote(),
        },
        "collection": collection,
        "writer": writer,
    }))
}

/// One immutable state object for an SSE frame.
pub fn state(
    console: &Console,
    state: &LiveState,
    replayed: bool,
    generation_changed: bool,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&json!({
        "version": 1,
        "console": {"instance": console.instance},
        "replayed": replayed,
        "generation_changed": generation_changed,
        "snapshot": state.snapshot,
        "collection": collection_json(&state.health),
        "writer": state.health.writer.as_ref().map(writer_json),
    }))
}

/// Encode the read-only EDR view. Disabled EDR still returns its schedule so the
/// page can explain why no lamp can be evaluated.
pub fn edr(
    console: &Console,
    view: Option<&EdrView>,
    now_ms: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let config = json!({
        "window_ms": millis(console.edr.window),
        "baseline_ms": millis(console.edr.baseline),
        "report_delay_ms": REPORT_DELAY_MS,
    });
    let stale = view.is_some_and(|value| edr_stale(value, now_ms));
    let value = if !console.edr.enabled {
        json!({
            "version": 1,
            "now_ms": now_ms,
            "enabled": false,
            "stale": false,
            "config": config,
            "view": null,
        })
    } else {
        json!({
            "version": 1,
            "now_ms": now_ms,
            "enabled": true,
            "stale": stale,
            "config": config,
            "view": view,
        })
    };
    serde_json::to_vec(&value)
}

const HOUR_MS: u64 = 60 * 60 * 1000;
const STALE_GRACE_MS: u64 = 15 * 60 * 1000;

/// Encode the ASN record for one source address. The embedded or external
/// database never leaves the process; only the bounded result is returned.
pub fn ip_info(
    address: std::net::IpAddr,
    lookup: &AsnLookup,
    now_ms: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let stale = lookup.built_at_ms.is_some_and(|built| {
        now_ms.saturating_sub(built) > ASN_STALE_MS
            || built.saturating_sub(now_ms) > ASN_MAX_FUTURE_SKEW_MS
    });
    serde_json::to_vec(&json!({
        "version": 1,
        "now_ms": now_ms,
        "ip": address.to_string(),
        "state": lookup.state,
        "asn": lookup.asn,
        "organization": lookup.organization,
        "database": lookup.database,
        "source": lookup.source,
        "built_at_ms": lookup.built_at_ms,
        "stale": stale,
    }))
}

/// Encode the optional registry record for one source address.
pub fn rdap(
    address: std::net::IpAddr,
    lookup: &RdapLookup,
    now_ms: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&json!({
        "version": 1,
        "now_ms": now_ms,
        "ip": address.to_string(),
        "enabled": lookup.enabled,
        "state": lookup.state,
        "cached": lookup.cached,
        "fetched_at_ms": lookup.fetched_at_ms,
        "expires_at_ms": lookup.expires_at_ms,
        "retry_after_ms": lookup.retry_after_ms,
        "registry": lookup.registry,
        "record": lookup.record,
    }))
}

/// The window end that should have been reported at `now_ms`. Reports run five
/// minutes after each UTC hour, so before :05 the expected end is the previous
/// hour end.
fn expected_report_window_end(now_ms: u64) -> u64 {
    let hour_end = now_ms / HOUR_MS * HOUR_MS;
    if now_ms >= hour_end.saturating_add(REPORT_DELAY_MS) {
        hour_end
    } else {
        hour_end.saturating_sub(HOUR_MS)
    }
}

/// Whether the view no longer describes the window the operator expects. This
/// is true when the task missed an evaluation or a restored report is older
/// than the expected hourly window.
fn edr_stale(view: &EdrView, now_ms: u64) -> bool {
    let schedule = &view.schedule;
    let Some(last) = schedule.last_evaluated_at_ms else {
        return false;
    };
    let Some(window) = schedule.last_window else {
        return true;
    };
    let age_limit = schedule
        .window_ms
        .saturating_add(schedule.report_delay_ms)
        .saturating_add(STALE_GRACE_MS);
    now_ms > last.saturating_add(age_limit)
        || window.until_ms < expected_report_window_end(now_ms.saturating_sub(STALE_GRACE_MS))
        || schedule
            .next_evaluation_at_ms
            .is_some_and(|next| now_ms > next.saturating_add(STALE_GRACE_MS))
}

fn millis(duration: std::time::Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn collection_json(health: &crate::console::collector::CollectorHealth) -> Value {
    json!({
        "connected": health.source_connected,
        "received_snapshots": health.received_snapshots,
        "stale_snapshots": health.stale_snapshots,
        "last_observed_at_ms": health.last_observed_at_ms,
        "last_committed_at_ms": health.last_committed_at_ms,
        "persistence_lag_ms": health.persistence_lag_ms,
        "pending_minutes": health.pending_minutes,
        "pending_events": health.pending_events,
        "pending_event_bytes": health.pending_event_bytes,
        "unconfirmed_metric_batches": health.unconfirmed_metric_batches,
        "unconfirmed_event_batches": health.unconfirmed_event_batches,
        "omitted_metric_minutes": health.omitted_metric_minutes,
        "omitted_events": health.omitted_events,
        "source_missed_updates": health.source_missed_updates,
        "source_additional_missed_updates": health.source_additional_missed_updates,
        "source_omitted_events": health.source_omitted_events,
        "source_gap": health.source_gap.map(|(start, end)| json!([start, end])),
        "source_error": health.source_error.as_ref().map(ToString::to_string),
        "storage_error": health.storage_error.as_ref().map(ToString::to_string),
        "batch_error": health.batch_error.as_ref().map(ToString::to_string),
        "checkpoint_error": health.checkpoint_error.as_ref().map(ToString::to_string),
    })
}

fn writer_json(health: &crate::console::Health) -> Value {
    json!({
        "state": match health.state {
            WriterState::Starting => "starting",
            WriterState::Running => "running",
            WriterState::Stopping => "stopping",
            WriterState::Stopped => "stopped",
            WriterState::Failed => "failed",
            WriterState::AtCapacity => "at_capacity",
        },
        "queued_items": health.queued_items,
        "in_flight_items": health.in_flight_items,
        "outstanding_bytes": health.outstanding_bytes,
        "accepted_batches": health.accepted_batches,
        "rejected_batches": health.rejected_batches,
        "committed_batches": health.committed_batches,
        "replayed_batches": health.replayed_batches,
        "failed_batches": health.failed_batches,
        "transient_retries": health.transient_retries,
        "oldest_pending_ms": health.oldest_pending_ms,
        "last_persisted_at_ms": health.last_persisted_at_ms,
        "last_error": health.last_error.as_ref().map(ToString::to_string),
    })
}

/// Encode a history page, dropping whole trailing buckets when the page would
/// exceed the response budget. The response reports the cut, the next start,
/// and the effective range the server selected.
pub fn history(
    page: &HistoryPage,
    instance: &str,
) -> Result<(Vec<u8>, usize, bool), serde_json::Error> {
    let mut encoded = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut next_start_ms = page.next_start_ms;
    for (index, bucket) in page.buckets.iter().enumerate() {
        let bytes = serde_json::to_vec(bucket)?;
        let needed = bytes.len() + usize::from(index != 0);
        let over = total + needed > MAX_HISTORY_BYTES;
        if over && !encoded.is_empty() {
            truncated = true;
            next_start_ms = Some(bucket.start_ms);
            break;
        }
        total += needed;
        encoded.push(bytes);
    }
    // The per-bucket payloads were already encoded for the budget check, so
    // they are streamed back verbatim as pre-validated JSON.
    let buckets: Vec<Box<serde_json::value::RawValue>> = encoded
        .iter()
        .map(|bytes| {
            serde_json::value::RawValue::from_string(String::from_utf8_lossy(bytes).into_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let head = HistoryHead {
        version: 1,
        instance,
        from_ms: page.from_ms,
        until_ms: page.until_ms,
        expiry_ms: page.expiry_ms,
        oldest_available_ms: page.oldest_available_ms,
        pending_minutes: page.pending_minutes,
        revision: page.revision,
        returned: encoded.len(),
        truncated,
        next_start_ms,
        buckets,
    };
    Ok((serde_json::to_vec(&head)?, head.returned, head.truncated))
}

#[derive(serde::Serialize)]
struct HistoryHead<'a> {
    version: u32,
    instance: &'a str,
    from_ms: u64,
    until_ms: u64,
    expiry_ms: u64,
    oldest_available_ms: Option<u64>,
    pending_minutes: u64,
    revision: u64,
    returned: usize,
    truncated: bool,
    next_start_ms: Option<u64>,
    buckets: Vec<Box<serde_json::value::RawValue>>,
}

pub fn correlations(page: &CorrelationPage) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&json!({
        "version": 1,
        "expiry_ms": page.expiry_ms,
        "evicted_records": page.evicted_records,
        "has_more": page.has_more,
        "records": page.records,
    }))
}

pub fn deception(
    page: &SessionPage,
    geoip: &GeoIp,
    now_ms: u64,
    from_ms: u64,
    until_ms: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut blind = 0u64;
    let mut scripted = 0u64;
    let mut adaptive = 0u64;
    let mut absorbed_requests = 0u64;
    let mut phantom_probes = 0u64;
    let mut semantic_gates_passed = 0u64;
    let mut milestones_reached = 0u64;
    let mut gravity_throttled = 0u64;
    let mut admin_locked_sessions = 0u64;
    let mut origin_pivot_sessions = 0u64;
    let mut mcp_calls = 0u64;
    let mut shadow_turns = 0u64;
    let mut challenge_turns = 0u64;
    let mut cheat_attempts = 0u64;
    let mut total_dwell_ms = 0u64;
    let mut max_dwell_ms = 0u64;
    let mut adaptive_dwell_ms = 0u64;
    let mut paced_turns = 0u64;
    let mut rewards_unlocked = 0u64;
    let mut contained_sessions = 0u64;

    let mut sessions = Vec::with_capacity(page.records.len());
    for session in &page.records {
        match session.tier {
            AdaptivityTier::Blind => blind = blind.saturating_add(1),
            AdaptivityTier::Scripted => scripted = scripted.saturating_add(1),
            AdaptivityTier::Adaptive => adaptive = adaptive.saturating_add(1),
        }
        let dwell_ms = session.dwell_ms();
        let contained = session.contained();
        total_dwell_ms = total_dwell_ms.saturating_add(dwell_ms);
        max_dwell_ms = max_dwell_ms.max(dwell_ms);
        if session.tier == AdaptivityTier::Adaptive {
            adaptive_dwell_ms = adaptive_dwell_ms.saturating_add(dwell_ms);
        }
        paced_turns = paced_turns.saturating_add(u64::from(session.paced_intervals));
        rewards_unlocked = rewards_unlocked.saturating_add(u64::from(session.rewards_unlocked));
        if contained {
            contained_sessions = contained_sessions.saturating_add(1);
        }
        absorbed_requests = absorbed_requests.saturating_add(u64::from(session.absorbed_requests));
        phantom_probes = phantom_probes.saturating_add(u64::from(session.phantom_probes));
        semantic_gates_passed =
            semantic_gates_passed.saturating_add(u64::from(session.semantic_gates_passed));
        milestones_reached =
            milestones_reached.saturating_add(u64::from(session.highest_milestone));
        gravity_throttled = gravity_throttled.saturating_add(u64::from(session.gravity_throttled));
        if session.admin_locked {
            admin_locked_sessions = admin_locked_sessions.saturating_add(1);
        }
        if session.origin_pivot_hits > 0 {
            origin_pivot_sessions = origin_pivot_sessions.saturating_add(1);
        }
        mcp_calls = mcp_calls.saturating_add(u64::from(session.mcp_calls));
        shadow_turns = shadow_turns.saturating_add(u64::from(session.shadow_turns));
        challenge_turns = challenge_turns.saturating_add(u64::from(session.challenge_turns));
        cheat_attempts = cheat_attempts.saturating_add(u64::from(session.cheat_attempts));
        let country = geoip
            .lookup(session.client)
            .map(|code| code.as_str().to_owned());
        sessions.push(json!({
            "session_id": session.session_id,
            "site": session.site,
            "client": session.client,
            "country": country,
            "first_seen_ms": session.first_seen_ms,
            "last_seen_ms": session.last_seen_ms,
            "dwell_ms": dwell_ms,
            "contained": contained,
            "tier": session.tier,
            "world": session.world,
            "entry_lure": session.entry_lure,
            "absorbed_requests": session.absorbed_requests,
            "lure_hits": session.lure_hits,
            "beacon_hits": session.beacon_hits,
            "credential_uses": session.credential_uses,
            "trail_hops": session.trail_hops,
            "max_trail_hop": session.max_trail_hop,
            "semantic_gates_passed": session.semantic_gates_passed,
            "trail_deviations": session.trail_deviations,
            "highest_milestone": session.highest_milestone,
            "phantom_probes": session.phantom_probes,
            "phantom_families": session.phantom_families(),
            "gravity_throttled": session.gravity_throttled,
            "admin_locked": session.admin_locked,
            "origin_pivot_hits": session.origin_pivot_hits,
            "mcp_calls": session.mcp_calls,
            "mcp_exploits": session.mcp_exploits,
            "shadow_turns": session.shadow_turns,
            "challenge_turns": session.challenge_turns,
            "cheat_attempts": session.cheat_attempts,
            "rewards_unlocked": session.rewards_unlocked,
            "subsec_intervals": session.subsec_intervals,
            "paced_intervals": session.paced_intervals,
        }));
    }

    serde_json::to_vec(&json!({
        "version": 1,
        "now_ms": now_ms,
        "from_ms": from_ms,
        "until_ms": until_ms,
        "expiry_ms": page.expiry_ms,
        "evicted_records": page.evicted_records,
        "has_more": page.has_more,
        "summary": {
            "sessions": page.records.len(),
            "blind": blind,
            "scripted": scripted,
            "adaptive": adaptive,
            "absorbed_requests": absorbed_requests,
            "phantom_probes": phantom_probes,
            "semantic_gates_passed": semantic_gates_passed,
            "milestones_reached": milestones_reached,
            "gravity_throttled": gravity_throttled,
            "admin_locked_sessions": admin_locked_sessions,
            "origin_pivot_sessions": origin_pivot_sessions,
            "contained_sessions": contained_sessions,
            "mcp_calls": mcp_calls,
            "shadow_turns": shadow_turns,
            "challenge_turns": challenge_turns,
            "cheat_attempts": cheat_attempts,
            "total_dwell_ms": total_dwell_ms,
            "max_dwell_ms": max_dwell_ms,
            "adaptive_dwell_ms": adaptive_dwell_ms,
            "paced_turns": paced_turns,
            "rewards_unlocked": rewards_unlocked,
        },
        "sessions": sessions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::history::{Grain, HistoryBucket};

    #[test]
    fn ip_info_evaluates_asn_staleness() {
        let built = 100_000_000;
        let lookup = crate::console::asn::AsnLookup {
            state: crate::console::asn::AsnState::Ok,
            asn: Some(15169),
            organization: Some("Google LLC".to_owned()),
            database: Some("DB-IP ASN Lite".to_owned()),
            source: Some("embedded"),
            built_at_ms: Some(built),
        };
        let skew_ok_json = ip_info(
            "8.8.8.8".parse().expect("ip"),
            &lookup,
            built - ASN_MAX_FUTURE_SKEW_MS,
        )
        .expect("encode");
        let skew_ok_value: Value = serde_json::from_slice(&skew_ok_json).expect("json");
        assert_eq!(skew_ok_value["stale"], false);

        let future_stale_json = ip_info(
            "8.8.8.8".parse().expect("ip"),
            &lookup,
            built - ASN_MAX_FUTURE_SKEW_MS - 1,
        )
        .expect("encode");
        let future_stale_value: Value = serde_json::from_slice(&future_stale_json).expect("json");
        assert_eq!(future_stale_value["stale"], true);

        let fresh_json = ip_info(
            "8.8.8.8".parse().expect("ip"),
            &lookup,
            built + ASN_STALE_MS,
        )
        .expect("encode");
        let fresh_value: Value = serde_json::from_slice(&fresh_json).expect("json");
        assert_eq!(fresh_value["stale"], false);

        let json = ip_info(
            "8.8.8.8".parse().expect("ip"),
            &lookup,
            built + ASN_STALE_MS + 1,
        )
        .expect("encode");
        let value: Value = serde_json::from_slice(&json).expect("json");
        assert_eq!(value["stale"], true);
        assert_eq!(value["asn"], 15169);
        assert_eq!(value["state"], "ok");

        let bare = crate::console::asn::AsnLookup {
            state: crate::console::asn::AsnState::NotGlobal,
            asn: None,
            organization: None,
            database: None,
            source: None,
            built_at_ms: None,
        };
        let bare_json = ip_info(
            "203.0.113.1".parse().expect("ip"),
            &bare,
            built + ASN_STALE_MS + 1,
        )
        .expect("encode");
        let bare_value: Value = serde_json::from_slice(&bare_json).expect("json");
        assert_eq!(bare_value["stale"], false);
    }

    #[test]
    fn expected_report_window_end_follows_the_five_minute_delay() {
        let hour = 1_700_000_000_000 / HOUR_MS * HOUR_MS;
        assert_eq!(expected_report_window_end(hour), hour - HOUR_MS);
        assert_eq!(
            expected_report_window_end(hour + 4 * 60 * 1000),
            hour - HOUR_MS
        );
        assert_eq!(expected_report_window_end(hour + 5 * 60 * 1000), hour);
        assert_eq!(expected_report_window_end(hour + 59 * 60 * 1000), hour);
    }

    #[test]
    fn stale_view_detection_uses_the_last_window_and_next_evaluation() {
        let config = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nconsole: { enabled: true, listen: 127.0.0.1:0, source: 127.0.0.1:9090, edr: { enabled: true } }\n",
        )
        .expect("config");
        let hour = 1_700_000_000_000 / HOUR_MS * HOUR_MS;
        let mut view = crate::console::edr::failed(config.console.edr, "test");
        assert!(!edr_stale(&view, hour));
        view.state = crate::console::edr::TaskState::Running;
        view.schedule.last_evaluated_at_ms = Some(hour + 5 * 60 * 1000);
        view.schedule.last_window = Some(crate::edr::Window {
            from_ms: hour - HOUR_MS,
            until_ms: hour,
        });
        view.schedule.next_evaluation_at_ms = Some(hour + HOUR_MS + 5 * 60 * 1000);
        assert!(!edr_stale(&view, hour + 20 * 60 * 1000));
        // A report at :05 is not instantly stale while the task is running.
        assert!(!edr_stale(&view, hour + 5 * 60 * 1000 + 30_000));
        // The next report was missed.
        assert!(edr_stale(&view, hour + HOUR_MS + 20 * 60 * 1000));
        // A restored report from before the expected window is stale even
        // while the next evaluation is still in the future.
        view.schedule.last_window = Some(crate::edr::Window {
            from_ms: hour - 2 * HOUR_MS,
            until_ms: hour - HOUR_MS,
        });
        view.schedule.last_evaluated_at_ms = Some(hour - HOUR_MS + 5 * 60 * 1000);
        assert!(edr_stale(&view, hour + 20 * 60 * 1000));
    }

    #[test]
    fn edr_disabled_response_includes_the_schedule_without_a_view() {
        let config = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nconsole: { enabled: true, listen: 127.0.0.1:0, source: 127.0.0.1:9090, edr: { enabled: false } }\n",
        )
        .expect("config");
        let bytes = edr(&config.console, None, 1234).expect("encode");
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(value["version"], 1);
        assert_eq!(value["enabled"], false);
        assert_eq!(value["view"], Value::Null);
        assert_eq!(value["now_ms"], 1234);
        assert!(value["config"]["window_ms"].as_u64().expect("window") > 0);
        assert!(value["config"]["baseline_ms"].as_u64().expect("baseline") > 0);
    }

    #[test]
    fn edr_view_encoding_keeps_the_failed_state_and_bounded_shape() {
        let config = crate::config::parse(
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nconsole: { enabled: true, listen: 127.0.0.1:0, source: 127.0.0.1:9090, edr: { enabled: true } }\n",
        )
        .expect("config");
        let view = crate::console::edr::failed(config.console.edr, "test failure");
        let bytes = edr(&config.console, Some(&view), 99).expect("encode");
        assert!(bytes.len() <= MAX_EDR_BYTES);
        let value: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(value["enabled"], true);
        assert_eq!(value["now_ms"], 99);
        assert_eq!(value["view"]["state"], "failed");
        assert_eq!(value["view"]["error"], "test failure");
        assert_eq!(value["view"]["detectors"].as_array().map(Vec::len), Some(5));
        assert_eq!(value["view"]["findings"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn history_encoding_is_bounded_and_reports_the_cut() {
        let bucket = HistoryBucket::empty(0, Grain::Minute);
        let page = HistoryPage {
            buckets: vec![bucket.clone(), bucket.clone(), bucket],
            from_ms: 0,
            until_ms: 180_000,
            expiry_ms: 1000,
            oldest_available_ms: Some(0),
            next_start_ms: Some(180_000),
            pending_minutes: 1,
            revision: 7,
        };
        let (json, returned, truncated) = history(&page, "local-waf").expect("encode");
        assert_eq!(returned, 3);
        assert!(!truncated);
        let value: Value = serde_json::from_slice(&json).expect("json");
        assert_eq!(value["revision"], 7);
        assert_eq!(value["from_ms"], 0);
        assert_eq!(value["until_ms"], 180_000);
        assert_eq!(value["buckets"].as_array().map(Vec::len), Some(3));
        assert_eq!(value["next_start_ms"], 180_000);
    }
}
