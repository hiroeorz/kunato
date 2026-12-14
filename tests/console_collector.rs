use std::sync::Arc;
use std::time::Duration;

use kunato::console::collector::{Collector, CollectorConfig};
use kunato::console::model::{MINUTE_MS, RejectionReason, SourceIdentity};
use kunato::console::{Error, ReadWindow, StorageConfig, Store, WriterConfig};
use kunato::observations::{self, Observations, StatisticsSnapshot};

fn fast_writer() -> WriterConfig {
    WriterConfig {
        metric_flush: Duration::from_millis(1),
        event_flush: Duration::from_millis(1),
        min_commit_interval: Duration::from_millis(1),
        ..WriterConfig::default()
    }
}

async fn requests(history: &Arc<Observations>, count: usize, rejected: bool) {
    for _ in 0..count {
        observations::observe(history.clone(), async {
            if rejected {
                observations::reject(RejectionReason::Rule);
            }
            http::Response::builder()
                .status(if rejected { 403 } else { 200 })
                .body(())
                .unwrap()
        })
        .await;
    }
}

fn source(packet: &StatisticsSnapshot) -> SourceIdentity {
    SourceIdentity {
        instance: CollectorConfig::default().instance,
        generation: packet.source.generation.clone(),
    }
}
fn window(packet: &StatisticsSnapshot) -> ReadWindow {
    ReadWindow {
        from_ms: packet.buckets[0].start_ms,
        until_ms: packet.observed_at_ms + 60_000,
        limit: 256,
    }
}

#[tokio::test]
async fn bounded_history_reader_serves_committed_reasons_without_taking_a_write_lock() {
    let temp = tempfile::tempdir().unwrap();
    let mut storage = StorageConfig::new(temp.path().join("history"));
    storage.clock = || 0;
    let mut collector =
        Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
            .await
            .unwrap();
    let reader = collector.history_reader();
    let history = Arc::new(Observations::new());
    requests(&history, 10, true).await;
    let packet = history.snapshot(0).unwrap();
    collector.receive(packet.clone()).await.unwrap();
    let stopped = collector.shutdown(Duration::from_secs(2)).await.unwrap();
    assert!(!stopped.timed_out);
    let connection = rusqlite::Connection::open(storage.directory.join("history.sqlite3")).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    let page = reader
        .history(kunato::console::HistoryQuery {
            instance: "local-waf".into(),
            site: None,
            from_ms: packet.buckets[0].start_ms,
            until_ms: packet.observed_at_ms + 60_000,
            range_ms: None,
            limit: 128,
            revision: None,
        })
        .await
        .unwrap();
    assert_eq!(page.pending_minutes, 0);
    assert_eq!(
        page.buckets
            .iter()
            .map(|bucket| bucket.reasons[&RejectionReason::Rule].sum)
            .sum::<u64>(),
        10
    );
    connection.execute_batch("ROLLBACK").unwrap();
}

async fn committed(collector: &mut Collector) {
    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        collector.tick(true);
        if collector.health().pending_minutes == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < until,
            "{:?}",
            collector.health()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test]
async fn latest_values_are_live_before_persistence_and_revisions_replace_counts() {
    let temp = tempfile::tempdir().unwrap();
    let config = StorageConfig::new(temp.path().join("history"));
    let history = Arc::new(Observations::new());
    let mut collector = Collector::start(config.clone(), fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    let live = collector.subscribe();
    requests(&history, 10, false).await;
    let first = history.snapshot(0).unwrap();
    collector.receive(first.clone()).await.unwrap();
    assert_eq!(live.borrow().as_ref().unwrap().counters.requests, Some(10));
    assert!(collector.health().last_committed_at_ms.is_none());
    requests(&history, 8, false).await;
    collector
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    requests(&history, 6, false).await;
    let last = history.snapshot(0).unwrap();
    collector.receive(last.clone()).await.unwrap();
    collector.receive(last.clone()).await.unwrap();
    collector.receive(first).await.unwrap();
    assert_eq!(collector.health().stale_snapshots, 2);
    assert_eq!(live.borrow().as_ref().unwrap().counters.requests, Some(24));
    committed(&mut collector).await;
    let report = collector.shutdown(Duration::from_secs(1)).await.unwrap();
    assert!(!report.timed_out);
    let mut store = Store::open(config.clone()).unwrap();
    assert_eq!(
        store
            .metrics(&source(&last), window(&last))
            .unwrap()
            .iter()
            .map(|bucket| bucket.counters.requests.unwrap())
            .sum::<u64>(),
        24
    );
    assert_eq!(
        store.checkpoint(&source(&last)).unwrap().unwrap().sequence,
        last.sequence
    );
    drop(store);
    let mut reopened = Collector::start(config.clone(), fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    requests(&history, 1, false).await;
    let next = history.snapshot(0).unwrap();
    reopened.receive(next.clone()).await.unwrap();
    reopened.shutdown(Duration::from_secs(1)).await.unwrap();
    let mut store = Store::open(config).unwrap();
    assert_eq!(
        store
            .metrics(&source(&next), window(&next))
            .unwrap()
            .iter()
            .map(|bucket| bucket.counters.requests.unwrap())
            .sum::<u64>(),
        25
    );
}

#[tokio::test]
async fn generation_reset_and_late_old_packets_keep_histories_separate() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let first = Arc::new(Observations::new());
    let second = Arc::new(Observations::new());
    requests(&first, 5, false).await;
    requests(&second, 1, false).await;
    let a = first.snapshot(0).unwrap();
    let b = second.snapshot(0).unwrap();
    let mut collector =
        Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
            .await
            .unwrap();
    collector.receive(a.clone()).await.unwrap();
    committed(&mut collector).await;
    collector.receive(b.clone()).await.unwrap();
    assert!(
        collector.health().storage_error.is_none(),
        "{:?}",
        collector.health()
    );
    assert!(collector.health().last_committed_at_ms.is_none());
    collector.receive(first.snapshot(0).unwrap()).await.unwrap();
    assert_eq!(
        collector
            .subscribe()
            .borrow()
            .as_ref()
            .unwrap()
            .source
            .generation,
        b.source.generation
    );
    let shutdown = collector.shutdown(Duration::from_secs(2)).await.unwrap();
    assert!(!shutdown.timed_out, "{:?}", shutdown.health);
    assert!(
        shutdown.health.last_error.is_none(),
        "{:?}",
        shutdown.health
    );
    let mut store = Store::open(storage).unwrap();
    assert_eq!(
        store
            .checkpoint(&source(&a))
            .unwrap()
            .unwrap()
            .snapshot
            .unwrap()
            .counters
            .requests,
        Some(5)
    );
    assert_eq!(
        store
            .checkpoint(&source(&b))
            .unwrap()
            .unwrap()
            .snapshot
            .unwrap()
            .counters
            .requests,
        Some(1)
    );
}

#[tokio::test]
async fn malformed_conflicting_and_regressed_inputs_do_not_replace_live_values() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let history = Arc::new(Observations::new());
    requests(&history, 2, false).await;
    let packet = history.snapshot(0).unwrap();
    let mut collector = Collector::start(storage, fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    collector.receive(packet.clone()).await.unwrap();
    let mut conflict = packet.clone();
    conflict.counters.requests = Some(1);
    assert_eq!(collector.receive(conflict).await, Err(Error::Conflict));
    let mut regression = packet.clone();
    regression.sequence += 1;
    regression.counters.requests = Some(0);
    assert!(collector.receive(regression).await.is_err());
    let mut malformed = packet;
    malformed.buckets[0].start_ms += 1;
    assert!(collector.receive(malformed).await.is_err());
    assert_eq!(
        collector
            .subscribe()
            .borrow()
            .as_ref()
            .unwrap()
            .counters
            .requests,
        Some(2)
    );
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
}

#[tokio::test]
async fn locked_database_does_not_wait_in_tick_or_stop_live_statistics() {
    let temp = tempfile::tempdir().unwrap();
    let mut storage = StorageConfig::new(temp.path().join("history"));
    storage.busy_timeout = Duration::from_millis(200);
    storage.operation_timeout = Duration::from_millis(250);
    let history = Arc::new(Observations::new());
    requests(&history, 1, false).await;
    let mut collector =
        Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
            .await
            .unwrap();
    collector
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    let lock = rusqlite::Connection::open(storage.directory.join("history.sqlite3")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let begin = std::time::Instant::now();
    collector.tick(true);
    assert!(begin.elapsed() < Duration::from_millis(100));
    requests(&history, 10, false).await;
    collector
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    assert_eq!(
        collector
            .subscribe()
            .borrow()
            .as_ref()
            .unwrap()
            .counters
            .requests,
        Some(11)
    );
    // A locked database is a transient condition: the writer requeues and
    // keeps running instead of latching a storage error, live statistics
    // stay current, and the pending backlog stays bounded. The first
    // transient retry depends on the writer task being scheduled, so wait
    // for it with a deadline instead of assuming an attempt inside a fixed
    // window.
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        collector.tick(false);
        let health = collector.health();
        let writer = health.writer.expect("writer health");
        if writer.transient_retries >= 1 {
            assert!(health.storage_error.is_none());
            assert!(health.batch_error.is_none());
            assert_eq!(writer.state, kunato::console::WriterState::Running);
            assert!(health.pending_minutes <= CollectorConfig::default().max_pending_minutes);
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "writer never observed the lock"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    lock.execute_batch("ROLLBACK").unwrap();

    // Once the lock is released, the backoff retry commits the backlog. A
    // bucket updated while its older revision was in flight stays pending
    // until its own newer revision commits, so drain through `tick`.
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        collector.tick(true);
        if collector.health().pending_minutes == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "persistence did not recover; pending: {}",
            collector.health().pending_minutes
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(collector.health().storage_error.is_none());
    collector.shutdown(Duration::from_secs(2)).await.unwrap();
    let mut store = Store::open(storage).unwrap();
    let packet = history.snapshot(0).unwrap();
    assert!(store.checkpoint(&source(&packet)).unwrap().is_some());
}

#[tokio::test]
async fn a_failed_checkpoint_read_is_retried_without_disabling_persistence() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let mut collector =
        Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
            .await
            .unwrap();
    let history = Arc::new(Observations::new());
    requests(&history, 1, false).await;
    let first = history.snapshot(0).unwrap();
    let admin = rusqlite::Connection::open(storage.directory.join("history.sqlite3")).unwrap();
    admin
        .execute_batch("ALTER TABLE checkpoints RENAME TO checkpoints_offline;")
        .unwrap();
    collector.receive(first).await.unwrap();
    assert!(collector.health().checkpoint_error.is_some());
    assert!(collector.health().storage_error.is_none());

    admin
        .execute_batch("ALTER TABLE checkpoints_offline RENAME TO checkpoints;")
        .unwrap();
    requests(&history, 1, false).await;
    let next = history.snapshot(0).unwrap();
    collector.receive(next.clone()).await.unwrap();
    assert!(collector.health().checkpoint_error.is_none());
    committed(&mut collector).await;
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
    let mut store = Store::open(storage).unwrap();
    assert_eq!(
        store.checkpoint(&source(&next)).unwrap().unwrap().sequence,
        next.sequence
    );
}

#[tokio::test]
async fn a_paused_collector_reports_the_missing_minutes_as_a_source_gap() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let mut collector = Collector::start(storage, fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    let history = Arc::new(Observations::new());
    requests(&history, 1, false).await;
    let first = history.snapshot(0).unwrap();
    collector.receive(first.clone()).await.unwrap();
    committed(&mut collector).await;
    assert!(collector.health().source_gap.is_none());

    let shift = 15 * MINUTE_MS;
    let mut later = first.clone();
    later.sequence += 1;
    later.observed_at_ms += shift;
    for bucket in &mut later.buckets {
        bucket.start_ms += shift;
    }
    for event in &mut later.events {
        event.occurred_at_ms += shift;
    }
    later.validate().unwrap();
    collector.receive(later).await.unwrap();
    assert!(collector.health().source_gap.is_some());
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
}

async fn events_committed(collector: &mut Collector) {
    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        collector.tick(true);
        let health = collector.health();
        if health.pending_events == 0 && health.unconfirmed_event_batches == 0 {
            break;
        }
        assert!(tokio::time::Instant::now() < until, "{health:?}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test]
async fn committed_event_positions_are_acknowledged_for_the_current_generation() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let mut collector = Collector::start(storage, fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    assert!(collector.event_ack().is_none());
    let history = Arc::new(Observations::new());
    requests(&history, 3, true).await;
    let packet = history.snapshot(0).unwrap();
    assert!(packet.event_sequence > 0);
    assert!(!packet.events.is_empty());
    collector.receive(packet.clone()).await.unwrap();
    events_committed(&mut collector).await;
    let (generation, sequence) = collector.event_ack().expect("acknowledgement");
    assert_eq!(generation, packet.source.generation);
    assert_eq!(sequence, packet.event_sequence);
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
}

#[tokio::test]
async fn committed_events_stay_in_the_live_view_after_the_source_purges_them() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let mut collector = Collector::start(storage, fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    let history = Arc::new(Observations::new());
    requests(&history, 3, true).await;
    let packet = history.snapshot(0).unwrap();
    collector.receive(packet.clone()).await.unwrap();
    events_committed(&mut collector).await;
    let (generation, sequence) = collector.event_ack().expect("acknowledgement");
    assert_eq!(generation, packet.source.generation);
    assert_eq!(sequence, packet.event_sequence);

    // The acknowledged fetch purges the source ring, so the next packet
    // carries no events even though the rejections stay counted.
    let shift = MINUTE_MS;
    let mut purged = packet.clone();
    purged.sequence += 1;
    purged.observed_at_ms += shift;
    for bucket in &mut purged.buckets {
        bucket.start_ms += shift;
    }
    purged.events.clear();
    purged.validate().unwrap();
    collector.receive(purged).await.unwrap();

    let live = collector
        .subscribe()
        .borrow()
        .clone()
        .expect("live view published");
    assert_eq!(live.counters.requests, Some(3));
    assert_eq!(live.counters.rejected_requests, Some(3));
    assert_eq!(
        live.events
            .iter()
            .map(|event| event.sequence)
            .collect::<Vec<_>>(),
        packet
            .events
            .iter()
            .map(|event| event.sequence)
            .collect::<Vec<_>>(),
        "a browser opening the console now must still see the committed events"
    );
    assert!(collector.latest().is_some());
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
}

#[tokio::test]
async fn event_replay_has_separate_progress_and_never_increments_request_totals() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let history = Arc::new(Observations::new());
    requests(&history, 3, true).await;
    let packet = history.snapshot(0).unwrap();
    let mut collector =
        Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
            .await
            .unwrap();
    collector.receive(packet.clone()).await.unwrap();
    collector
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    collector.shutdown(Duration::from_secs(2)).await.unwrap();
    let mut store = Store::open(storage.clone()).unwrap();
    let events = SourceIdentity {
        instance: format!("{}:events", source(&packet).instance),
        generation: packet.source.generation.clone(),
    };
    assert_eq!(store.events(&events, window(&packet)).unwrap().len(), 3);
    assert_eq!(
        store
            .checkpoint(&source(&packet))
            .unwrap()
            .unwrap()
            .snapshot
            .unwrap()
            .counters
            .requests,
        Some(3)
    );
    drop(store);
    let mut reopened = Collector::start(storage.clone(), fast_writer(), CollectorConfig::default())
        .await
        .unwrap();
    reopened
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    reopened.shutdown(Duration::from_secs(1)).await.unwrap();
    let mut store = Store::open(storage).unwrap();
    assert_eq!(store.events(&events, window(&packet)).unwrap().len(), 3);
}

#[tokio::test]
async fn bounded_detail_loss_is_durable_without_affecting_minute_totals() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let history = Arc::new(Observations::new());
    requests(&history, 64, true).await;
    let packet = history.snapshot(0).unwrap();
    let config = CollectorConfig {
        max_pending_events: 1,
        ..CollectorConfig::default()
    };
    let mut collector = Collector::start(storage.clone(), fast_writer(), config)
        .await
        .unwrap();
    collector.receive(packet.clone()).await.unwrap();
    assert_eq!(
        collector.health().omitted_events,
        packet.events.len() as u64 - 1
    );
    assert_eq!(
        collector
            .subscribe()
            .borrow()
            .as_ref()
            .unwrap()
            .counters
            .requests,
        Some(64)
    );
    collector.shutdown(Duration::from_secs(2)).await.unwrap();
    let mut store = Store::open(storage).unwrap();
    let checkpoint = store.checkpoint(&source(&packet)).unwrap().unwrap();
    assert_eq!(
        checkpoint.snapshot.unwrap().counters.rejected_requests,
        Some(64)
    );
    let quality: serde_json::Value = serde_json::from_str(&checkpoint.cursor.unwrap()).unwrap();
    assert_eq!(quality["omitted_events"], packet.events.len() as u64 - 1);
    assert_eq!(quality["source_omitted_events"], packet.events_omitted);
}

#[tokio::test]
async fn collector_interval_does_not_stack_the_writers_metric_delay() {
    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));
    let config = CollectorConfig {
        persist_interval: Duration::from_millis(20),
        ..CollectorConfig::default()
    };
    let mut collector = Collector::start(storage, WriterConfig::default(), config)
        .await
        .unwrap();
    let history = Arc::new(Observations::new());
    requests(&history, 1, false).await;
    collector
        .receive(history.snapshot(0).unwrap())
        .await
        .unwrap();
    assert!(collector.health().last_committed_at_ms.is_none());
    let until = tokio::time::Instant::now() + Duration::from_secs(1);
    while collector.health().last_committed_at_ms.is_none() {
        assert!(tokio::time::Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(5)).await;
        collector.tick(false);
    }
    assert_eq!(collector.health().pending_minutes, 0);
    collector.shutdown(Duration::from_secs(1)).await.unwrap();
}

#[tokio::test]
async fn collector_caps_session_batch_within_writer_limits_and_preserves_same_ms_mutations() {
    use kunato::console::sessions::SessionQuery;
    use kunato::decoy::telemetry::{AdaptivityTier, DecoySession};
    use std::net::{IpAddr, Ipv4Addr};

    let temp = tempfile::tempdir().unwrap();
    let storage = StorageConfig::new(temp.path().join("history"));

    // Tight max_batch_records = max_pending_minutes + 1 (= 11) so 15 sessions
    // CANNOT fit into one metric batch; the collector must split sessions
    // cleanly across snapshots instead of tripping storage_error.
    let config = CollectorConfig {
        max_pending_minutes: 10,
        max_pending_events: 10,
        max_event_bytes: 16 * 1024,
        persist_interval: Duration::from_millis(1),
        ..CollectorConfig::default()
    };
    let writer = WriterConfig {
        max_batch_records: 11, // 1 checkpoint + 1 metric bucket + at most 9 sessions
        max_batch_bytes: 512 * 1024,
        ..fast_writer()
    };
    let mut collector = Collector::start(storage.clone(), writer, config)
        .await
        .unwrap();
    let history = Arc::new(Observations::new());
    requests(&history, 1, false).await;

    let mut p1 = history.snapshot(0).unwrap();
    let seen_ms = p1.observed_at_ms;
    let make_session = |idx: u8, tier: AdaptivityTier, admin_locked: bool| DecoySession {
        session_id: format!("{idx:016x}"),
        site: "blog".to_owned(),
        client: IpAddr::V4(Ipv4Addr::new(203, 0, 113, idx)),
        first_seen_ms: seen_ms.saturating_sub(50_000),
        last_seen_ms: seen_ms,
        tier,
        world: "ci-release".to_owned(),
        entry_lure: Some("dotenv".to_owned()),
        absorbed_requests: 2,
        lure_hits: 1,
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
        admin_locked,
        origin_pivot_hits: 0,
        mcp_calls: 0,
        mcp_exploits: 0,
        shadow_turns: 0,
        challenge_turns: 0,
        cheat_attempts: 0,
        rewards_unlocked: 0,
        subsec_intervals: 0,
        paced_intervals: 1,
    };

    // Snapshot 1 carries 15 sessions (1 Adaptive + 14 Blind), exceeding max_batch_records=11.
    // Even without extra follow-up snapshots, dedicated session flights drain overflow sessions.
    p1.decoy_sessions = (1..=15u8)
        .map(|i| {
            make_session(
                i,
                if i == 15 {
                    AdaptivityTier::Adaptive
                } else {
                    AdaptivityTier::Blind
                },
                false,
            )
        })
        .collect();
    collector.receive(p1).await.unwrap();
    committed(&mut collector).await;
    assert!(collector.health().storage_error.is_none());

    // Snapshot 2 mutates session #15 at the EXACT same `last_seen_ms` and
    // `absorbed_requests` (setting `admin_locked = true` and `origin_pivot_hits = 1`).
    // Calling `shutdown()` immediately (no synthetic p3 snapshot!) must drain BOTH
    // the overflow sessions AND the same-ms mutation.
    requests(&history, 1, false).await;
    let mut p2 = history.snapshot(0).unwrap();
    let mut mutated = make_session(15, AdaptivityTier::Adaptive, true);
    mutated.origin_pivot_hits = 1;
    p2.decoy_sessions = vec![mutated];
    collector.receive(p2).await.unwrap();
    collector.shutdown(Duration::from_secs(2)).await.unwrap();

    let mut store = Store::open(storage).unwrap();
    let page = store
        .sessions(&SessionQuery {
            source: "local-waf".into(),
            tier: None,
            from_ms: seen_ms.saturating_sub(60_000),
            until_ms: seen_ms.saturating_add(60_000),
            limit: 32,
        })
        .unwrap();
    assert_eq!(page.records.len(), 15);
    let s15 = page
        .records
        .iter()
        .find(|s| s.session_id == "000000000000000f")
        .expect("adaptive session persisted");
    assert!(
        s15.admin_locked,
        "same-ms admin_locked mutation must persist"
    );
    assert_eq!(s15.origin_pivot_hits, 1);
}
