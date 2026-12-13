use kunato::console::measurements::AdditionalMeasurements;
use kunato::console::model::{
    Checkpoint, Counters, Coverage, EventRecord, MetricBucket, SourceIdentity, WriteBatch,
};
use kunato::console::{StorageConfig, Store};
use kunato::edr::{self, Evidence, Options, TelemetryState, Window};

const HOUR_MS: u64 = 60 * 60 * 1000;
const MINUTE_MS: u64 = 60 * 1000;
const NOW: u64 = 1_700_000_040_000;

fn source() -> SourceIdentity {
    SourceIdentity {
        instance: "edr-test".into(),
        generation: "boot".into(),
    }
}

fn bucket(start_ms: u64, failures: u64, source: &str, version: u32) -> MetricBucket {
    let mut additional = AdditionalMeasurements::measured();
    additional.version = version;
    additional.completed_requests = failures + 10;
    if version >= 2 {
        additional.auth_failures = failures;
        for _ in 0..failures {
            additional.auth_sources.record(source, false, false);
            additional.auth_paths.record("/login", false, false);
            additional
                .unique_auth_sources
                .insert("auth-source-ip-v1", source.as_bytes());
        }
    }
    additional.validate().unwrap();
    MetricBucket {
        start_ms,
        site: None,
        revision: 1,
        counters: Counters {
            requests: Some(failures + 10),
            ..Counters::default()
        },
        connections: None,
        coverage: Coverage {
            observed_ms: MINUTE_MS as u32,
            incomplete: false,
            omitted_events: None,
        },
        outcomes: None,
        additional: Some(Box::new(additional)),
    }
}

fn write_database(temp: &tempfile::TempDir, buckets: Vec<MetricBucket>) -> std::path::PathBuf {
    let mut config = StorageConfig::new(temp.path().join("history"));
    config.clock = || NOW;
    let mut store = Store::open(config.clone()).unwrap();
    let batch = WriteBatch {
        checkpoint: Checkpoint {
            source: source(),
            sequence: 1,
            cursor: None,
            snapshot: None,
        },
        events: Vec::<EventRecord>::new(),
        metrics: buckets,
        sessions: Vec::new(),
    };
    store.write_batch(&batch).unwrap();
    temp.path().join("history").join("history.sqlite3")
}

fn window() -> Window {
    Window {
        from_ms: NOW - HOUR_MS,
        until_ms: NOW,
    }
}

#[test]
fn slow_authentication_source_is_detected_without_flagging_single_failures() {
    let temp = tempfile::tempdir().unwrap();
    let mut buckets = Vec::new();
    for minute in 0..60 {
        let start = NOW - HOUR_MS + minute * MINUTE_MS;
        if minute % 5 == 0 {
            buckets.push(bucket(start, 1, "203.0.113.7", 2));
        } else if minute % 17 == 0 {
            buckets.push(bucket(start, 1, "198.51.100.2", 2));
        } else {
            buckets.push(bucket(start, 0, "198.51.100.1", 2));
        }
    }

    let database = write_database(&temp, buckets);
    let options = Options::new(
        database,
        Window {
            from_ms: NOW - HOUR_MS,
            until_ms: NOW,
        },
    );
    let report = edr::analyze(&options).unwrap();
    assert_eq!(report.telemetry, TelemetryState::Present);
    assert_eq!(report.summary.auth_failures, 15);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].source,
        Some("203.0.113.7".parse().unwrap())
    );
    assert!(matches!(
        report.findings[0].evidence,
        Evidence::SlowAuthentication(_)
    ));
}

#[test]
fn distributed_single_failure_campaign_is_reverse_brute_force() {
    let temp = tempfile::tempdir().unwrap();
    let mut buckets = Vec::new();
    for minute in 0..60 {
        let start = NOW - HOUR_MS + minute * MINUTE_MS;
        let mut failures = 0;
        if minute < 40 {
            failures = 1;
        }
        buckets.push(bucket(
            start,
            failures,
            &format!("198.51.100.{}", minute + 1),
            2,
        ));
    }
    let database = write_database(&temp, buckets);
    let report = edr::analyze(&Options::new(database, window())).unwrap();
    assert_eq!(report.summary.auth_failures, 40);
    assert_eq!(report.findings.len(), 1);
    assert!(matches!(
        report.findings[0].evidence,
        Evidence::ReverseBruteForce(_)
    ));
}

#[test]
fn version_one_records_do_not_invent_findings() {
    let temp = tempfile::tempdir().unwrap();
    let mut buckets = Vec::new();
    for minute in 0..60 {
        buckets.push(bucket(
            NOW - HOUR_MS + minute * MINUTE_MS,
            1,
            "203.0.113.7",
            1,
        ));
    }
    let database = write_database(&temp, buckets);
    let report = edr::analyze(&Options::new(database, window())).unwrap();
    assert_eq!(report.telemetry, TelemetryState::Missing);
    assert!(report.findings.is_empty());
    assert!(report.notes.iter().any(|note| note.contains("version 2")));
}

#[test]
fn analyzer_rejects_an_unrelated_sqlite_database() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("other.sqlite3");
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE unrelated(value TEXT);")
        .unwrap();
    drop(connection);
    let error = edr::analyze(&Options::new(path, window())).unwrap_err();
    assert!(error.to_string().contains("not a Kunato console database"));
}

#[test]
fn adaptive_recon_session_reports_high_on_pivot_and_medium_on_absorbed_and_missing_on_pre_v4() {
    // Pre-v4 buckets keep decoy_telemetry Missing and never fabricate findings.
    let pre_v4 = tempfile::tempdir().unwrap();
    let v3_buckets: Vec<MetricBucket> = (0..60)
        .map(|m| bucket(NOW - HOUR_MS + m * MINUTE_MS, 0, "198.51.100.1", 3))
        .collect();
    let db_v3 = write_database(&pre_v4, v3_buckets);
    let report_v3 = edr::analyze(&Options::new(db_v3, window())).unwrap();
    assert_eq!(report_v3.decoy_telemetry, TelemetryState::Missing);
    assert!(report_v3.findings.is_empty());

    // v4 buckets with two Adaptive sources:
    // - 203.0.113.55: adaptive + origin pivot -> High severity
    // - 198.51.100.77: sustained absorbed adaptive (3 adaptive signals across 3 minutes, 0 pivots) -> Medium severity
    let temp = tempfile::tempdir().unwrap();
    let mut buckets = Vec::new();
    for minute in 0..60 {
        let start = NOW - HOUR_MS + minute * MINUTE_MS;
        let mut b = bucket(start, 0, "198.51.100.1", 4);
        let additional = b.additional.as_mut().unwrap();
        let mut activity = kunato::console::measurements::DecoyActivity::default();
        if minute == 10 {
            activity.absorbed_requests = 12;
            activity.phantom_probes = 4;
            activity.phantom_adaptations = 2;
            activity.trail_hops = 5;
            activity.semantic_gates_passed = 5;
            activity.milestones_reached = 1;
            activity.gravity_throttled = 2;
            activity.admin_locks = 1;
            activity.mcp_calls = 4;
            activity.mcp_exploits = 2;
            activity.shadow_turns = 3;
            activity
                .adaptive_sources
                .record("203.0.113.55", false, false);
            activity.pivot_sources.record("203.0.113.55", false, false);
        }
        if matches!(minute, 20..=22) {
            activity.absorbed_requests = 8;
            activity.trail_hops = 3;
            activity.semantic_gates_passed = 3;
            activity
                .adaptive_sources
                .record("198.51.100.77", false, false);
        }
        additional.decoy_activity = Some(activity);
        additional.validate().unwrap();
        buckets.push(b);
    }

    let db_v4 = write_database(&temp, buckets);
    let report = edr::analyze(&Options::new(db_v4, window())).unwrap();
    assert_eq!(report.decoy_telemetry, TelemetryState::Present);

    let high = report
        .findings
        .iter()
        .find(|f| {
            f.kind == edr::FindingKind::AdaptiveReconSession
                && f.source == Some("203.0.113.55".parse().unwrap())
        })
        .expect("high adaptive pivot finding");
    assert_eq!(high.severity, edr::Severity::High);
    if let Evidence::AdaptiveReconSession(ev) = &high.evidence {
        assert_eq!(ev.origin_pivots, 1);
        assert_eq!(ev.admin_locks, 1);
        assert_eq!(ev.gravity_throttled, 2);
        assert_eq!(ev.mcp_calls, 4);
        assert_eq!(ev.mcp_exploits, 2);
        assert_eq!(ev.shadow_turns, 3);
    } else {
        panic!("expected AdaptiveReconSession evidence");
    }

    let medium = report
        .findings
        .iter()
        .find(|f| {
            f.kind == edr::FindingKind::AdaptiveReconSession
                && f.source == Some("198.51.100.77".parse().unwrap())
        })
        .expect("medium absorbed adaptive finding");
    assert_eq!(medium.severity, edr::Severity::Medium);
    if let Evidence::AdaptiveReconSession(ev) = &medium.evidence {
        assert_eq!(ev.origin_pivots, 0);
        assert_eq!(ev.adaptive_events, 3);
        assert_eq!(ev.active_buckets, 3);
    } else {
        panic!("expected AdaptiveReconSession evidence");
    }
}
