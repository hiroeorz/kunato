//! Counter-based reception, bounded coalescing, and asynchronous persistence.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use bytes::Bytes;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use super::model::{
    Checkpoint, CounterSnapshot, Counters, EventRecord, MINUTE_MS, MetricBucket, SourceIdentity,
    WriteBatch,
};
use super::{
    EVENT_ACK_HEADER, Error, Receipt, StorageConfig, Store, SubmitError, Writer, WriterConfig,
};
use crate::observations::{MAX_SNAPSHOT_BYTES, StatisticsSnapshot};
use crate::proxy::{BodyExt, Full};

/// Live-view event window mirroring the WAF detail ring (64 events /
/// 64 KiB), so browsers keep seeing recent events after the acknowledgement
/// of a committed batch purges them from the source ring.
const RETAINED_EVENTS: usize = 64;
const RETAINED_EVENT_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct CollectorConfig {
    pub instance: String,
    pub sample_interval: Duration,
    pub persist_interval: Duration,
    pub max_generations: usize,
    pub max_pending_minutes: usize,
    pub max_pending_events: usize,
    pub max_event_bytes: usize,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            instance: "local-waf".into(),
            sample_interval: Duration::from_secs(1),
            persist_interval: Duration::from_secs(10),
            max_generations: 2,
            max_pending_minutes: 10,
            max_pending_events: 128,
            max_event_bytes: 128 * 1024,
        }
    }
}

impl CollectorConfig {
    fn validate(&self) -> Result<(), Error> {
        SourceIdentity {
            instance: self.instance.clone(),
            generation: "validation".into(),
        }
        .validate()?;
        if self.instance.len() > 120
            || !(1..=4).contains(&self.max_generations)
            || !(10..=120).contains(&self.max_pending_minutes)
            || !(1..=128).contains(&self.max_pending_events)
            || !(16 * 1024..=128 * 1024).contains(&self.max_event_bytes)
        {
            return Err(Error::Invalid("invalid collector memory bounds"));
        }
        super::validate_duration(self.sample_interval, Duration::from_secs(60))?;
        super::validate_duration(self.persist_interval, Duration::from_secs(60))
    }
}

#[derive(Clone, Debug, Default)]
pub struct CollectorHealth {
    pub writer: Option<super::Health>,
    pub unconfirmed_metric_batches: usize,
    pub unconfirmed_event_batches: usize,
    pub persistence_lag_ms: Option<u64>,
    pub source_connected: bool,
    pub received_snapshots: u64,
    pub stale_snapshots: u64,
    pub last_observed_at_ms: Option<u64>,
    pub last_committed_at_ms: Option<u64>,
    pub pending_minutes: usize,
    pub pending_events: usize,
    pub pending_event_bytes: usize,
    pub omitted_metric_minutes: u64,
    pub omitted_events: u64,
    pub source_missed_updates: u64,
    pub source_additional_missed_updates: Option<u64>,
    pub source_omitted_events: u64,
    pub source_gap: Option<(u64, u64)>,
    pub storage_error: Option<Error>,
    pub batch_error: Option<Error>,
    pub checkpoint_error: Option<Error>,
    pub source_error: Option<Error>,
}

enum ReadRequest {
    Checkpoint {
        source: SourceIdentity,
        reply: oneshot::Sender<Result<Option<Checkpoint>, Error>>,
    },
    History {
        query: super::HistoryQuery,
        reply: oneshot::Sender<Result<super::HistoryPage, Error>>,
    },
    Correlations {
        query: super::correlations::CorrelationQuery,
        reply: oneshot::Sender<Result<super::correlations::CorrelationPage, Error>>,
    },
    Sessions {
        query: super::sessions::SessionQuery,
        reply: oneshot::Sender<Result<super::sessions::SessionPage, Error>>,
    },
}

#[derive(Clone)]
pub struct HistoryReader {
    requests: mpsc::SyncSender<ReadRequest>,
}

impl HistoryReader {
    fn start(config: StorageConfig) -> Result<Self, Error> {
        let (requests, incoming) = mpsc::sync_channel::<ReadRequest>(4);
        std::thread::Builder::new()
            .name("kunato-history-read".into())
            .spawn(move || {
                let mut store = Store::open(config);
                while let Ok(request) = incoming.recv() {
                    match request {
                        ReadRequest::Checkpoint { source, reply } => {
                            let result = match &mut store {
                                Ok(store) => store.checkpoint(&source),
                                Err(error) => Err(error.clone()),
                            };
                            let _ = reply.send(result);
                        }
                        ReadRequest::History { query, reply } => {
                            let result = match &mut store {
                                Ok(store) => store.history(&query),
                                Err(error) => Err(error.clone()),
                            };
                            let _ = reply.send(result);
                        }
                        ReadRequest::Correlations { query, reply } => {
                            let result = match &mut store {
                                Ok(store) => store.correlations(&query),
                                Err(error) => Err(error.clone()),
                            };
                            let _ = reply.send(result);
                        }
                        ReadRequest::Sessions { query, reply } => {
                            let result = match &mut store {
                                Ok(store) => store.sessions(&query),
                                Err(error) => Err(error.clone()),
                            };
                            let _ = reply.send(result);
                        }
                    }
                }
            })?;
        Ok(Self { requests })
    }
    async fn checkpoint(&self, source: SourceIdentity) -> Result<Option<Checkpoint>, Error> {
        tokio::time::timeout(Duration::from_millis(750), async {
            for attempt in 0..8 {
                let (reply, result) = oneshot::channel();
                let value = match self.requests.try_send(ReadRequest::Checkpoint {
                    source: source.clone(),
                    reply,
                }) {
                    Ok(()) => result.await.map_err(|_| Error::WorkerStopped)?,
                    Err(mpsc::TrySendError::Full(_)) => Err(Error::Busy),
                    Err(mpsc::TrySendError::Disconnected(_)) => Err(Error::WorkerStopped),
                };
                if !matches!(value, Err(Error::Busy | Error::OperationTimeout)) || attempt == 7 {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(Error::Busy)
        })
        .await
        .map_err(|_| Error::OperationTimeout)?
    }

    /// Queue a bounded history read on the owned database thread, not the async executor.
    pub async fn history(&self, query: super::HistoryQuery) -> Result<super::HistoryPage, Error> {
        query.validate()?;
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(ReadRequest::History { query, reply })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => Error::Busy,
                mpsc::TrySendError::Disconnected(_) => Error::WorkerStopped,
            })?;
        tokio::time::timeout(Duration::from_millis(750), result)
            .await
            .map_err(|_| Error::OperationTimeout)?
            .map_err(|_| Error::WorkerStopped)?
    }

    /// Read compact selected evidence on the same bounded database worker.
    pub async fn correlations(
        &self,
        query: super::correlations::CorrelationQuery,
    ) -> Result<super::correlations::CorrelationPage, Error> {
        query.validate()?;
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(ReadRequest::Correlations { query, reply })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => Error::Busy,
                mpsc::TrySendError::Disconnected(_) => Error::WorkerStopped,
            })?;
        tokio::time::timeout(Duration::from_millis(750), result)
            .await
            .map_err(|_| Error::OperationTimeout)?
            .map_err(|_| Error::WorkerStopped)?
    }

    /// Read compact deception session timelines on the same bounded database worker.
    pub async fn sessions(
        &self,
        query: super::sessions::SessionQuery,
    ) -> Result<super::sessions::SessionPage, Error> {
        query.validate()?;
        let (reply, result) = oneshot::channel();
        self.requests
            .try_send(ReadRequest::Sessions { query, reply })
            .map_err(|error| match error {
                mpsc::TrySendError::Full(_) => Error::Busy,
                mpsc::TrySendError::Disconnected(_) => Error::WorkerStopped,
            })?;
        tokio::time::timeout(Duration::from_millis(750), result)
            .await
            .map_err(|_| Error::OperationTimeout)?
            .map_err(|_| Error::WorkerStopped)?
    }
}

struct Flight {
    receipt: Receipt,
    checkpoint: Checkpoint,
    revisions: Vec<(u64, u64)>,
    /// Exact session snapshots flushed in this flight; cleared from
    /// `pending_sessions` on commit only if unchanged since submission.
    flushed_sessions: Vec<crate::decoy::telemetry::DecoySession>,
    /// Event records carried by the flight; counted as omitted if the batch
    /// is lost, because the submit path already drained `state.events`.
    records: u64,
}
struct State {
    committed_at_ms: Option<u64>,
    source_omitted_events: u64,
    source_missed_updates: u64,
    source: SourceIdentity,
    sequence: u64,
    fingerprint: Vec<u8>,
    at: u64,
    counters: Counters,
    committed: u64,
    event_received: u64,
    event_committed: u64,
    session_committed: u64,
    buckets: BTreeMap<u64, MetricBucket>,
    pending_sessions: BTreeMap<String, crate::decoy::telemetry::DecoySession>,
    events: Vec<EventRecord>,
    /// Running encoded size of `events`, mirroring the WAF-side ring budget.
    event_bytes: usize,
    /// Newest events kept for the live view. Committing a batch frees the
    /// source ring through the acknowledgement, so this window is what live
    /// consumers see once their events have left the ring.
    retained: Vec<EventRecord>,
    retained_bytes: usize,
    metric_flight: Option<Flight>,
    event_flight: Option<Flight>,
    session_flight: Option<Flight>,
    submitted: Instant,
    session_submitted: Instant,
    session_has_overflow: bool,
}

pub struct Collector {
    config: CollectorConfig,
    max_batch_records: usize,
    max_batch_bytes: usize,
    reader: HistoryReader,
    writer: Option<Writer>,
    states: Vec<State>,
    dropped_minute_until: Option<u64>,
    live: watch::Sender<Option<Arc<StatisticsSnapshot>>>,
    health: CollectorHealth,
}

impl Collector {
    pub async fn start(
        storage: StorageConfig,
        writer_config: WriterConfig,
        config: CollectorConfig,
    ) -> Result<Self, Error> {
        config.validate()?;
        storage.validate()?;
        let metric_bytes =
            (config.max_pending_minutes + 1) * super::model::MAX_RECORD_BYTES * 2 + 8192;
        let event_bytes = (config.max_event_bytes + super::model::MAX_RECORD_BYTES) * 2 + 8192;
        if config.max_pending_minutes + 1 > writer_config.max_batch_records
            || config.max_pending_events + 1 > writer_config.max_batch_records
            || metric_bytes > writer_config.max_batch_bytes
            || event_bytes > writer_config.max_batch_bytes
        {
            return Err(Error::Invalid(
                "collector groups exceed writer transaction limits",
            ));
        }
        // Open the migration-capable reader before opening the writer connection.
        let reader = HistoryReader::start(storage.clone())?;
        reader
            .checkpoint(SourceIdentity {
                instance: config.instance.clone(),
                generation: "initialization".into(),
            })
            .await?;
        let max_batch_records = writer_config.max_batch_records;
        let max_batch_bytes = writer_config.max_batch_bytes;
        let writer = Writer::start(storage, writer_config).await?;
        let (live, _) = watch::channel(None);
        Ok(Self {
            config,
            max_batch_records,
            max_batch_bytes,
            reader,
            writer: Some(writer),
            states: Vec::new(),
            dropped_minute_until: None,
            live,
            health: CollectorHealth::default(),
        })
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<StatisticsSnapshot>>> {
        self.live.subscribe()
    }

    pub fn history_reader(&self) -> HistoryReader {
        self.reader.clone()
    }

    /// Event position already committed to storage for the newest source
    /// generation. The next snapshot request acknowledges it so the WAF can
    /// drop those events from its bounded detail ring. An acknowledgement for
    /// a generation the WAF no longer runs is ignored there.
    pub fn event_ack(&self) -> Option<(String, u64)> {
        self.states
            .last()
            .map(|state| (state.source.generation.clone(), state.event_committed))
    }

    pub fn health(&self) -> CollectorHealth {
        let mut health = self.health.clone();
        health.last_committed_at_ms = self.states.last().and_then(|state| state.committed_at_ms);
        health.writer = self.writer.as_ref().map(Writer::health);
        health.unconfirmed_metric_batches = self
            .states
            .iter()
            .filter(|state| state.metric_flight.is_some())
            .count();
        health.unconfirmed_event_batches = self
            .states
            .iter()
            .filter(|state| state.event_flight.is_some())
            .count();
        health.persistence_lag_ms = health
            .last_observed_at_ms
            .zip(health.last_committed_at_ms)
            .map(|(observed, committed)| observed.saturating_sub(committed));
        health.pending_minutes = self.states.iter().map(|state| state.buckets.len()).sum();
        health.pending_events = self.states.iter().map(|state| state.events.len()).sum();
        health.pending_event_bytes = self.states.iter().map(|state| state.event_bytes).sum();
        health
    }

    pub async fn receive(&mut self, packet: StatisticsSnapshot) -> Result<(), Error> {
        packet.validate()?;
        let encoded = serde_json::to_vec(&packet)
            .map_err(|_| Error::Invalid("invalid statistics encoding"))?;
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err(Error::Invalid("statistics snapshot exceeds byte limit"));
        }
        let fingerprint = digest(&SHA256, &encoded).as_ref().to_vec();
        self.poll();
        let source = SourceIdentity {
            instance: self.config.instance.clone(),
            generation: packet.source.generation.clone(),
        };
        let index = match self.states.iter().position(|state| state.source == source) {
            Some(index) => index,
            None => {
                let baseline = match self.reader.checkpoint(source.clone()).await {
                    Ok(checkpoint) => checkpoint,
                    Err(error) => {
                        self.health.checkpoint_error = Some(error);
                        return Ok(());
                    }
                };
                let event_source = event_source(&source);
                let event_baseline = match self.reader.checkpoint(event_source).await {
                    Ok(checkpoint) => checkpoint,
                    Err(error) => {
                        self.health.checkpoint_error = Some(error);
                        return Ok(());
                    }
                };
                let session_source = session_source(&source);
                let session_baseline = match self.reader.checkpoint(session_source).await {
                    Ok(checkpoint) => checkpoint,
                    Err(error) => {
                        self.health.checkpoint_error = Some(error);
                        return Ok(());
                    }
                };
                self.health.checkpoint_error = None;
                if let Some(previous) = self.states.last() {
                    let first = packet
                        .buckets
                        .first()
                        .map_or(packet.observed_at_ms, |bucket| bucket.start_ms);
                    note_gap(&mut self.health, previous.at, first);
                }
                if self.states.len() >= self.config.max_generations {
                    let removable = self.states.iter().position(|state| {
                        state.buckets.is_empty()
                            && state.pending_sessions.is_empty()
                            && state.events.is_empty()
                            && state.metric_flight.is_none()
                            && state.event_flight.is_none()
                            && state.session_flight.is_none()
                    });
                    if let Some(index) = removable {
                        self.states.remove(index);
                    } else {
                        self.tick(true);
                        self.note_dropped_packet(&packet);
                        return Ok(());
                    }
                }
                if let Some(checkpoint) = &baseline
                    && let Some(snapshot) = &checkpoint.snapshot
                {
                    let first = packet
                        .buckets
                        .first()
                        .map_or(packet.observed_at_ms, |bucket| bucket.start_ms);
                    note_gap(&mut self.health, snapshot.observed_at_ms, first);
                }
                self.states.push(State {
                    committed_at_ms: baseline
                        .as_ref()
                        .and_then(|checkpoint| checkpoint.snapshot.as_ref())
                        .map(|snapshot| snapshot.observed_at_ms),
                    source_omitted_events: packet.events_omitted,
                    source_missed_updates: packet.missed_updates,
                    source,
                    sequence: baseline
                        .as_ref()
                        .map_or(0, |checkpoint| checkpoint.sequence),
                    fingerprint: Vec::new(),
                    at: baseline
                        .as_ref()
                        .and_then(|checkpoint| checkpoint.snapshot.as_ref())
                        .map_or(0, |snapshot| snapshot.observed_at_ms),
                    counters: baseline
                        .as_ref()
                        .and_then(|checkpoint| checkpoint.snapshot.as_ref())
                        .map_or_else(Counters::default, |snapshot| snapshot.counters.clone()),
                    committed: baseline.map_or(0, |checkpoint| checkpoint.sequence),
                    event_received: event_baseline
                        .as_ref()
                        .map_or(0, |checkpoint| checkpoint.sequence),
                    event_committed: event_baseline.map_or(0, |checkpoint| checkpoint.sequence),
                    session_committed: session_baseline.map_or(0, |checkpoint| checkpoint.sequence),
                    buckets: BTreeMap::new(),
                    pending_sessions: BTreeMap::new(),
                    events: Vec::new(),
                    event_bytes: 0,
                    retained: Vec::new(),
                    retained_bytes: 0,
                    metric_flight: None,
                    event_flight: None,
                    session_flight: None,
                    submitted: Instant::now(),
                    session_submitted: Instant::now(),
                    session_has_overflow: false,
                });
                self.live
                    .send_replace(Some(Arc::new(self.live_view(&packet))));
                self.states.len() - 1
            }
        };
        if index + 1 != self.states.len() {
            self.health.stale_snapshots = self.health.stale_snapshots.saturating_add(1);
            return Ok(());
        }
        let state = &mut self.states[index];
        if packet.sequence < state.sequence {
            self.health.stale_snapshots = self.health.stale_snapshots.saturating_add(1);
            return Ok(());
        }
        if packet.sequence == state.sequence {
            if !state.fingerprint.is_empty() && fingerprint != state.fingerprint {
                return Err(Error::Conflict);
            }
            self.health.stale_snapshots = self.health.stale_snapshots.saturating_add(1);
            return Ok(());
        }
        if state.at != 0 {
            let first = packet
                .buckets
                .first()
                .map_or(packet.observed_at_ms, |bucket| bucket.start_ms);
            note_gap(&mut self.health, state.at, first);
        }
        if packet.observed_at_ms < state.at || counters_decreased(&state.counters, &packet.counters)
        {
            return Err(Error::Invalid(
                "counter source regressed without a generation change",
            ));
        }
        for bucket in &packet.buckets {
            if bucket.revision <= state.committed {
                continue;
            }
            if state
                .buckets
                .get(&bucket.start_ms)
                .is_none_or(|old| bucket.revision > old.revision)
            {
                state.buckets.insert(bucket.start_ms, bucket.clone());
            }
        }
        for session in &packet.decoy_sessions {
            match state.pending_sessions.get_mut(&session.session_id) {
                Some(existing) => existing.merge_monotonic(session),
                None => {
                    if state.pending_sessions.len() >= 32
                        && let Some(evict_key) = state
                            .pending_sessions
                            .iter()
                            .min_by_key(|(_, s)| (s.tier, s.last_seen_ms))
                            .map(|(k, _)| k.clone())
                    {
                        state.pending_sessions.remove(&evict_key);
                    }
                    state
                        .pending_sessions
                        .insert(session.session_id.clone(), session.clone());
                }
            }
        }
        while state.buckets.len() > self.config.max_pending_minutes {
            if let Some((start, _)) = state.buckets.pop_first() {
                self.health.omitted_metric_minutes =
                    self.health.omitted_metric_minutes.saturating_add(1);
                self.health.source_gap = Some(match self.health.source_gap {
                    Some((from, until)) => (from.min(start), until.max(start + MINUTE_MS)),
                    None => (start, start + MINUTE_MS),
                });
            }
        }
        for event in &packet.events {
            if event.sequence <= state.event_received {
                continue;
            }
            let bytes = event_bytes(event);
            retain_event(state, event);
            while state.events.len() >= self.config.max_pending_events
                || state.event_bytes.saturating_add(bytes) > self.config.max_event_bytes
            {
                let replacement = if event.decoy.is_some() {
                    state.events.iter().position(|old| old.decoy.is_none())
                } else {
                    None
                };
                if let Some(index) = replacement {
                    let removed = state.events.remove(index);
                    state.event_bytes = state.event_bytes.saturating_sub(event_bytes(&removed));
                } else {
                    break;
                }
                self.health.omitted_events = self.health.omitted_events.saturating_add(1);
            }
            if state.events.len() >= self.config.max_pending_events
                || state.event_bytes.saturating_add(bytes) > self.config.max_event_bytes
            {
                self.health.omitted_events = self.health.omitted_events.saturating_add(1);
                continue;
            }
            state.events.push(event.clone());
            state.event_bytes += bytes;
        }
        state.events.sort_by_key(|event| event.sequence);
        state.event_received = state.event_received.max(packet.event_sequence);
        state.sequence = packet.sequence;
        state.fingerprint = fingerprint;
        state.at = packet.observed_at_ms;
        state.counters = packet.counters.clone();
        state.source_omitted_events = packet.events_omitted;
        state.source_missed_updates = packet.missed_updates;
        self.health.source_connected = true;
        self.health.source_error = None;
        self.health.received_snapshots = self.health.received_snapshots.saturating_add(1);
        self.health.last_observed_at_ms = Some(packet.observed_at_ms);
        self.health.source_missed_updates = packet.missed_updates;
        self.health.source_additional_missed_updates = packet.additional_missed_updates;
        self.health.source_omitted_events = packet.events_omitted;
        self.live
            .send_replace(Some(Arc::new(self.live_view(&packet))));
        self.tick(false);
        Ok(())
    }

    /// The packet as live consumers should see it: the source's latest
    /// counters with the retained event window standing in for events the
    /// acknowledgement already purged from the source ring.
    fn live_view(&self, packet: &StatisticsSnapshot) -> StatisticsSnapshot {
        let mut view = packet.clone();
        if let Some(state) = self.states.last() {
            view.events = state.retained.clone();
        }
        view
    }

    /// Snapshot currently published to live consumers.
    pub fn latest(&self) -> Option<Arc<StatisticsSnapshot>> {
        self.live.borrow().clone()
    }

    pub fn tick(&mut self, force: bool) {
        self.poll();
        if self.health.storage_error.is_some() {
            return;
        }
        let Some(writer) = &self.writer else {
            return;
        };
        for state in &mut self.states {
            let due = force || state.submitted.elapsed() >= self.config.persist_interval;
            if state.metric_flight.is_none() && state.sequence > state.committed && due {
                let cursor = health_cursor(&self.health, state);
                let checkpoint = Checkpoint {
                    source: state.source.clone(),
                    sequence: state.sequence,
                    cursor: Some(cursor),
                    snapshot: Some(CounterSnapshot {
                        observed_at_ms: state.at,
                        counters: state.counters.clone(),
                    }),
                };
                let batch = WriteBatch {
                    checkpoint: checkpoint.clone(),
                    metrics: state.buckets.values().cloned().collect(),
                    events: Vec::new(),
                    sessions: Vec::new(),
                };
                match writer.try_submit(batch) {
                    Ok(receipt) => {
                        state.metric_flight = Some(Flight {
                            receipt,
                            checkpoint,
                            revisions: state
                                .buckets
                                .values()
                                .map(|bucket| (bucket.start_ms, bucket.revision))
                                .collect(),
                            flushed_sessions: Vec::new(),
                            records: 0,
                        });
                        state.submitted = Instant::now();
                        // The collector already performed the ten-second coalescing delay.
                        writer.request_flush();
                    }
                    Err(SubmitError::Full | SubmitError::Contended) => (),
                    Err(SubmitError::Closed) => {
                        self.health.storage_error = Some(Error::WorkerStopped)
                    }
                    Err(SubmitError::Invalid(error)) => self.health.storage_error = Some(error),
                }
            }
            let sessions_due = force
                || state.session_has_overflow
                || state.session_submitted.elapsed() >= self.config.persist_interval;
            if state.session_flight.is_none() && !state.pending_sessions.is_empty() && sessions_due
            {
                let cursor = health_cursor(&self.health, state);
                let checkpoint = Checkpoint {
                    source: session_source(&state.source),
                    sequence: state.session_committed.saturating_add(1),
                    cursor: Some(cursor),
                    snapshot: None,
                };
                let max_sessions = self.max_batch_records.saturating_sub(1).min(32);
                let mut sessions: Vec<_> = state.pending_sessions.values().cloned().collect();
                sessions.sort_by(|a, b| {
                    b.tier
                        .cmp(&a.tier)
                        .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                        .then_with(|| a.session_id.cmp(&b.session_id))
                });
                sessions.truncate(max_sessions);
                let mut batch = WriteBatch {
                    checkpoint: checkpoint.clone(),
                    metrics: Vec::new(),
                    events: Vec::new(),
                    sessions,
                };
                // Trim sessions so the session batch never exceeds writer
                // transaction byte or record limits; overflow sessions remain
                // queued and drain immediately on the next flight.
                while !batch.sessions.is_empty() {
                    let fits = match super::storage::PreparedBatch::new(&batch) {
                        Ok(prepared) => {
                            prepared.bytes <= self.max_batch_bytes
                                && prepared.records <= self.max_batch_records
                        }
                        Err(_) => false,
                    };
                    if fits {
                        break;
                    }
                    batch.sessions.pop();
                }
                if batch.sessions.is_empty() {
                    state.pending_sessions.clear();
                    state.session_has_overflow = false;
                } else {
                    let flushed_sessions = batch.sessions.clone();
                    match writer.try_submit(batch) {
                        Ok(receipt) => {
                            state.session_flight = Some(Flight {
                                receipt,
                                checkpoint,
                                revisions: Vec::new(),
                                flushed_sessions,
                                records: 0,
                            });
                            state.session_submitted = Instant::now();
                            writer.request_flush();
                        }
                        Err(SubmitError::Full | SubmitError::Contended) => (),
                        Err(SubmitError::Closed) => {
                            self.health.storage_error = Some(Error::WorkerStopped)
                        }
                        Err(SubmitError::Invalid(error)) => self.health.storage_error = Some(error),
                    }
                }
            }
            if state.event_flight.is_none() && state.event_received > state.event_committed {
                let cursor = health_cursor(&self.health, state);
                let records = state.events.len() as u64;
                let checkpoint = Checkpoint {
                    source: event_source(&state.source),
                    sequence: state.event_received,
                    cursor: Some(cursor),
                    snapshot: None,
                };
                let batch = WriteBatch {
                    checkpoint: checkpoint.clone(),
                    metrics: Vec::new(),
                    events: state.events.clone(),
                    sessions: Vec::new(),
                };
                match writer.try_submit(batch) {
                    Ok(receipt) => {
                        state.events.clear();
                        state.event_bytes = 0;
                        state.event_flight = Some(Flight {
                            receipt,
                            checkpoint,
                            revisions: Vec::new(),
                            flushed_sessions: Vec::new(),
                            records,
                        });
                    }
                    Err(SubmitError::Full | SubmitError::Contended) => (),
                    Err(SubmitError::Closed) => {
                        self.health.storage_error = Some(Error::WorkerStopped)
                    }
                    Err(SubmitError::Invalid(error)) => self.health.storage_error = Some(error),
                }
            }
        }
    }

    fn poll(&mut self) {
        for state in &mut self.states {
            if let Some(flight) = &mut state.metric_flight
                && let Some(result) = flight.receipt.try_result()
            {
                match result {
                    Ok(_) => {
                        state.committed = flight.checkpoint.sequence;
                        state.committed_at_ms = flight
                            .checkpoint
                            .snapshot
                            .as_ref()
                            .map(|snapshot| snapshot.observed_at_ms);
                        for (start, revision) in &flight.revisions {
                            if state
                                .buckets
                                .get(start)
                                .is_some_and(|bucket| bucket.revision == *revision)
                            {
                                state.buckets.remove(start);
                            }
                        }
                        self.health.batch_error = None;
                    }
                    Err(error) if batch_failure(&error) => {
                        self.health.batch_error = Some(error);
                        self.health.omitted_metric_minutes = self
                            .health
                            .omitted_metric_minutes
                            .saturating_add(state.buckets.len() as u64);
                        state.buckets.clear();
                        state.committed = flight.checkpoint.sequence;
                    }
                    Err(error) => self.health.storage_error = Some(error),
                }
                state.metric_flight = None;
            }
            if let Some(flight) = &mut state.session_flight
                && let Some(result) = flight.receipt.try_result()
            {
                match result {
                    Ok(_) => {
                        state.session_committed = flight.checkpoint.sequence;
                        for flushed in &flight.flushed_sessions {
                            if state.pending_sessions.get(&flushed.session_id) == Some(flushed) {
                                state.pending_sessions.remove(&flushed.session_id);
                            }
                        }
                        state.session_has_overflow = !state.pending_sessions.is_empty();
                        self.health.batch_error = None;
                    }
                    Err(error) if batch_failure(&error) => {
                        self.health.batch_error = Some(error);
                        state.pending_sessions.clear();
                        state.session_has_overflow = false;
                        state.session_committed = flight.checkpoint.sequence;
                    }
                    Err(error) => self.health.storage_error = Some(error),
                }
                state.session_flight = None;
            }
            if let Some(flight) = &mut state.event_flight
                && let Some(result) = flight.receipt.try_result()
            {
                match result {
                    Ok(_) => {
                        state.event_committed = flight.checkpoint.sequence;
                        self.health.batch_error = None;
                    }
                    Err(error) if batch_failure(&error) => {
                        self.health.batch_error = Some(error);
                        // The submit path already drained the flight's events
                        // from `state.events`, so both the lost batch and any
                        // later arrivals are part of the omission lower bound.
                        self.health.omitted_events = self
                            .health
                            .omitted_events
                            .saturating_add(flight.records)
                            .saturating_add(state.events.len() as u64);
                        state.events.clear();
                        state.event_bytes = 0;
                        state.event_committed = flight.checkpoint.sequence;
                    }
                    Err(error) => {
                        self.health.omitted_events =
                            self.health.omitted_events.saturating_add(flight.records);
                        self.health.storage_error = Some(error);
                    }
                }
                state.event_flight = None;
            }
        }
    }

    pub fn source_failed(&mut self, error: Error) {
        self.health.source_connected = false;
        self.health.source_error = Some(error);
    }

    fn note_dropped_packet(&mut self, packet: &StatisticsSnapshot) {
        let Some(first) = packet.buckets.first().map(|bucket| bucket.start_ms) else {
            return;
        };
        let last = packet
            .buckets
            .last()
            .map_or(first, |bucket| bucket.start_ms);
        let counted = self.dropped_minute_until.unwrap_or(0);
        let fresh = packet
            .buckets
            .iter()
            .filter(|bucket| bucket.start_ms > counted)
            .count();
        self.health.omitted_metric_minutes = self
            .health
            .omitted_metric_minutes
            .saturating_add(fresh as u64);
        self.dropped_minute_until = Some(last.max(counted));
        note_gap(&mut self.health, first, last.saturating_add(MINUTE_MS));
    }

    pub async fn shutdown(mut self, timeout: Duration) -> Result<super::ShutdownReport, Error> {
        super::validate_duration(timeout, Duration::from_secs(30))?;
        let end = Instant::now() + timeout;
        loop {
            self.tick(true);
            if let Some(writer) = &self.writer {
                writer.request_flush();
            }
            let pending = self.states.iter().any(|state| {
                state.sequence > state.committed
                    || state.event_received > state.event_committed
                    || !state.pending_sessions.is_empty()
                    || state.metric_flight.is_some()
                    || state.event_flight.is_some()
                    || state.session_flight.is_some()
            });
            if !pending || self.health.storage_error.is_some() || Instant::now() >= end {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let remaining = end
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let timed_out = Instant::now() >= end;
        let mut report = self
            .writer
            .take()
            .ok_or(Error::WorkerStopped)?
            .shutdown(remaining)
            .await?;
        report.timed_out |= timed_out;
        Ok(report)
    }
}

const SOURCE_GAP_MS: u64 = 2 * MINUTE_MS;

fn batch_failure(error: &Error) -> bool {
    matches!(
        error,
        Error::Conflict | Error::CompactedInput | Error::Invalid(_)
    )
}

fn note_gap(health: &mut CollectorHealth, from: u64, until: u64) {
    if from == 0 || until <= from.saturating_add(SOURCE_GAP_MS) {
        return;
    }
    health.source_gap = Some(match health.source_gap {
        Some((start, end)) => (start.min(from), end.max(until)),
        None => (from, until),
    });
}

/// Admission metadata serialized into a checkpoint cursor. Built only when a
/// flight is actually about to be submitted.
fn health_cursor(health: &CollectorHealth, state: &State) -> String {
    serde_json::json!({
        "omitted_metric_minutes": health.omitted_metric_minutes,
        "omitted_events": health.omitted_events,
        "source_gap": health.source_gap,
        "source_omitted_events": state.source_omitted_events,
        "source_missed_updates": state.source_missed_updates,
    })
    .to_string()
}

fn event_source(source: &SourceIdentity) -> SourceIdentity {
    SourceIdentity {
        instance: format!("{}:events", source.instance),
        generation: source.generation.clone(),
    }
}

fn session_source(source: &SourceIdentity) -> SourceIdentity {
    // Keep `instance` unchanged so `Store::sessions` queries by `source.instance`
    // find every session; suffix `generation` so session flights maintain their
    // own monotonic checkpoint sequence independent of metric snapshots.
    let mut generation = source.generation.clone();
    generation.truncate(119);
    generation.push_str(":sessions");
    SourceIdentity {
        instance: source.instance.clone(),
        generation,
    }
}
fn event_bytes(event: &EventRecord) -> usize {
    serde_json::to_vec(event).map_or(super::model::MAX_RECORD_BYTES, |json| json.len())
}

/// Fold an event into the retained live window with the source ring's bounds
/// and decoy-priority eviction, so the live view matches what the source
/// would still export without acknowledgement.
fn retain_event(state: &mut State, event: &EventRecord) {
    let bytes = event_bytes(event);
    while state.retained.len() >= RETAINED_EVENTS
        || state.retained_bytes.saturating_add(bytes) > RETAINED_EVENT_BYTES
    {
        let replacement = state
            .retained
            .iter()
            .position(|old| old.decoy.is_none())
            .or_else(|| event.decoy.is_some().then_some(0));
        let Some(index) = replacement else {
            return;
        };
        let old = state.retained.remove(index);
        state.retained_bytes = state.retained_bytes.saturating_sub(event_bytes(&old));
    }
    state.retained_bytes += bytes;
    state.retained.push(event.clone());
}

fn counters_decreased(old: &Counters, new: &Counters) -> bool {
    fn scalar_decreased(old: Option<u64>, new: Option<u64>) -> bool {
        old.is_some_and(|old| new.is_none_or(|new| new < old))
    }
    fn map_decreased<K: Ord, V: Ord>(
        old: Option<&BTreeMap<K, V>>,
        new: Option<&BTreeMap<K, V>>,
    ) -> bool {
        old.is_some_and(|old| {
            old.iter().any(|(key, value)| {
                new.and_then(|new| new.get(key))
                    .is_none_or(|current| current < value)
            })
        })
    }
    [
        (old.requests, new.requests),
        (old.rejected_requests, new.rejected_requests),
        (old.log_requests, new.log_requests),
        (old.rule_matches, new.rule_matches),
        (old.response_blocks, new.response_blocks),
        (old.rate_limited_requests, new.rate_limited_requests),
        (old.banned_requests, new.banned_requests),
        (old.overloaded_requests, new.overloaded_requests),
        (
            old.upstream_connection_failures,
            new.upstream_connection_failures,
        ),
        (old.upstream_timeouts, new.upstream_timeouts),
        (
            old.decoy_credential_use_requests,
            new.decoy_credential_use_requests,
        ),
        (old.decoy_occurrence_requests, new.decoy_occurrence_requests),
        (old.decoy_blocked_requests, new.decoy_blocked_requests),
        (old.decoy_issued, new.decoy_issued),
        (old.response_log_requests, new.response_log_requests),
        (old.aborted_requests, new.aborted_requests),
    ]
    .into_iter()
    .any(|(old, new)| scalar_decreased(old, new))
        || map_decreased(
            old.rejection_reasons.as_ref(),
            new.rejection_reasons.as_ref(),
        )
        || map_decreased(
            old.rejection_classes.as_ref(),
            new.rejection_classes.as_ref(),
        )
}

pub struct HttpSource {
    address: SocketAddr,
    client: Client<HttpConnector, Full<Bytes>>,
}

impl HttpSource {
    pub fn new(address: SocketAddr) -> Result<Self, Error> {
        if !address.ip().is_loopback() || address.port() == 0 {
            return Err(Error::Invalid(
                "statistics source must be a loopback socket",
            ));
        }
        Ok(Self {
            address,
            client: Client::builder(TokioExecutor::new()).build_http(),
        })
    }

    /// Fetch one snapshot. `ack` carries the event position already committed
    /// to storage for the WAF generation the collector believes is current;
    /// the source ignores it when the generation does not match.
    pub async fn fetch(&self, ack: Option<(&str, u64)>) -> Result<StatisticsSnapshot, Error> {
        tokio::time::timeout(Duration::from_millis(750), async {
            let mut builder =
                http::Request::builder().uri(format!("http://{}/console/snapshot", self.address));
            if let Some((generation, sequence)) = ack {
                builder = builder.header(EVENT_ACK_HEADER, format!("{generation}|{sequence}"));
            }
            let request = builder
                .body(Full::new(Bytes::new()))
                .map_err(|_| Error::Invalid("invalid source request"))?;
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| Error::Io("statistics source connection failed".into()))?;
            if response.status() != http::StatusCode::OK {
                return Err(Error::Io("statistics source did not return success".into()));
            }
            let mut body = response.into_body();
            let mut bytes = Vec::new();
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|_| Error::Io("statistics source body failed".into()))?;
                if let Some(data) = frame.data_ref() {
                    if bytes.len().saturating_add(data.len()) > MAX_SNAPSHOT_BYTES {
                        return Err(Error::Invalid("source response exceeds byte limit"));
                    }
                    bytes.extend_from_slice(data);
                }
            }
            let packet: StatisticsSnapshot = serde_json::from_slice(&bytes)
                .map_err(|_| Error::Invalid("invalid source snapshot JSON"))?;
            packet.validate()?;
            Ok(packet)
        })
        .await
        .map_err(|_| Error::OperationTimeout)?
    }
}

pub async fn run(
    source: HttpSource,
    collector: &mut Collector,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut interval = tokio::time::interval(collector.config.sample_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => { if changed.is_err() || *shutdown.borrow_and_update() { break; } },
            _ = interval.tick() => {
                let ack = collector.event_ack();
                let result = tokio::select! {
                    _ = shutdown.changed() => break,
                    result = source.fetch(
                        ack.as_ref()
                            .map(|(generation, sequence)| (generation.as_str(), *sequence)),
                    ) => result,
                };
                match result {
                    Ok(packet) => if let Err(error) = collector.receive(packet).await { collector.source_failed(error); },
                    Err(error) => collector.source_failed(error),
                }
                collector.tick(false);
            }
        }
    }
}
