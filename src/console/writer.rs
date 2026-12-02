//! Nonblocking admission and batched persistence on an owned OS thread.

use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::oneshot;

use super::model::{MAX_BATCH_BYTES, MAX_BATCH_RECORDS, WriteBatch};
use super::storage::PreparedBatch;
use super::{Error, StorageConfig, Store, WriteReport, validate_duration};

#[derive(Clone, Debug)]
pub struct WriterConfig {
    pub max_queue_items: usize,
    pub max_queue_bytes: usize,
    /// Counts events, metric buckets, and checkpoints together.
    pub max_batch_records: usize,
    pub max_batch_bytes: usize,
    pub event_flush: Duration,
    pub metric_flush: Duration,
    pub min_commit_interval: Duration,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            max_queue_items: 1024,
            max_queue_bytes: 4 * 1024 * 1024,
            max_batch_records: 200,
            max_batch_bytes: 512 * 1024,
            event_flush: Duration::from_secs(1),
            metric_flush: Duration::from_secs(10),
            min_commit_interval: Duration::from_millis(100),
        }
    }
}

impl WriterConfig {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=4096).contains(&self.max_queue_items)
            || !(4096..=64 * 1024 * 1024).contains(&self.max_queue_bytes)
            || !(1..=MAX_BATCH_RECORDS).contains(&self.max_batch_records)
            || !(1024..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
            || self.max_batch_bytes > self.max_queue_bytes
        {
            return Err(Error::Invalid("invalid writer queue or batch limits"));
        }
        validate_duration(self.event_flush, Duration::from_secs(60))?;
        validate_duration(self.metric_flush, Duration::from_secs(60))?;
        validate_duration(self.min_commit_interval, Duration::from_secs(1))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriterState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    AtCapacity,
}

#[derive(Clone, Debug)]
pub struct Health {
    pub state: WriterState,
    pub queued_items: usize,
    pub in_flight_items: usize,
    /// Retained encoded payloads and their admission overhead, including in-flight work.
    pub outstanding_bytes: usize,
    pub accepted_batches: u64,
    pub rejected_batches: u64,
    pub committed_batches: u64,
    pub replayed_batches: u64,
    pub failed_batches: u64,
    /// Writes that hit a transient `Busy` or `OperationTimeout` and were requeued.
    pub transient_retries: u64,
    pub oldest_pending_ms: Option<u64>,
    pub last_persisted_at_ms: Option<u64>,
    pub last_error: Option<Error>,
    pub maintenance: Option<super::MaintenanceReport>,
    pub maintenance_error: Option<Error>,
}

#[derive(Debug, thiserror::Error)]
pub enum SubmitError {
    #[error("console persistence queue is full")]
    Full,
    #[error("console persistence queue is momentarily contended")]
    Contended,
    #[error("console persistence is not accepting observations")]
    Closed,
    #[error(transparent)]
    Invalid(Error),
}

pub struct Receipt(oneshot::Receiver<Result<WriteReport, Error>>);

impl Receipt {
    pub fn try_result(&mut self) -> Option<Result<WriteReport, Error>> {
        match self.0.try_recv() {
            Ok(result) => Some(result),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(Error::WorkerStopped)),
        }
    }
    /// A timeout means the outcome is unknown; it does not cancel a commit.
    pub async fn wait(self, timeout: Duration) -> Result<WriteReport, Error> {
        validate_duration(timeout, Duration::from_secs(60))?;
        tokio::time::timeout(timeout, self.0)
            .await
            .map_err(|_| Error::ReceiptTimeout)?
            .map_err(|_| Error::WorkerStopped)?
    }
}

#[derive(Clone, Debug)]
pub struct ShutdownReport {
    pub timed_out: bool,
    pub health: Health,
}

struct Pending {
    batch: PreparedBatch,
    queued_at: Instant,
    completion: oneshot::Sender<Result<WriteReport, Error>>,
}

struct Queue {
    force_flush: bool,
    pending: VecDeque<Pending>,
    in_flight: usize,
    in_flight_oldest: Option<Instant>,
    bytes: usize,
    /// Backoff before the next attempt after a transient write failure.
    retry_at: Option<Instant>,
    transient_delay: Duration,
    health: Health,
}

struct Shared {
    queue: Mutex<Queue>,
    wake: Condvar,
    accepting: AtomicBool,
    stopping: AtomicBool,
    cancel: Arc<AtomicBool>,
    rejected: AtomicU64,
    config: WriterConfig,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn health(&self) -> Health {
        let queue = self.lock();
        let mut health = queue.health.clone();
        health.queued_items = queue.pending.len();
        health.in_flight_items = queue.in_flight;
        health.outstanding_bytes = queue.bytes;
        health.rejected_batches = self.rejected.load(Ordering::Relaxed);
        let oldest = queue
            .pending
            .front()
            .map(|item| item.queued_at)
            .into_iter()
            .chain(queue.in_flight_oldest)
            .min();
        health.oldest_pending_ms =
            oldest.map(|instant| instant.elapsed().as_millis().min(u128::from(u64::MAX)) as u64);
        health
    }

    fn stop(&self) {
        let _queue = self.lock();
        self.accepting.store(false, Ordering::Release);
        self.stopping.store(true, Ordering::Release);
        self.wake.notify_all();
    }

    fn fail(&self, error: Error) {
        self.accepting.store(false, Ordering::Release);
        let mut queue = self.lock();
        queue.health.state = if error == Error::Capacity {
            WriterState::AtCapacity
        } else {
            WriterState::Failed
        };
        queue.health.last_error = Some(error.clone());
        while let Some(pending) = queue.pending.pop_front() {
            queue.bytes = queue.bytes.saturating_sub(pending.batch.bytes);
            queue.health.failed_batches = queue.health.failed_batches.saturating_add(1);
            let _ = pending.completion.send(Err(error.clone()));
        }
    }
}

pub struct Writer {
    shared: Arc<Shared>,
    done: Option<oneshot::Receiver<()>>,
    thread: Option<JoinHandle<()>>,
}

/// First backoff after a transient write failure; doubles up to the cap below.
const TRANSIENT_RETRY_BASE: Duration = Duration::from_millis(250);
const TRANSIENT_RETRY_MAX: Duration = Duration::from_secs(5);

impl Writer {
    pub async fn start(storage: StorageConfig, config: WriterConfig) -> Result<Self, Error> {
        storage.validate()?;
        config.validate()?;
        let health = Health {
            state: WriterState::Starting,
            queued_items: 0,
            in_flight_items: 0,
            outstanding_bytes: 0,
            accepted_batches: 0,
            rejected_batches: 0,
            committed_batches: 0,
            replayed_batches: 0,
            failed_batches: 0,
            transient_retries: 0,
            oldest_pending_ms: None,
            last_persisted_at_ms: None,
            last_error: None,
            maintenance: None,
            maintenance_error: None,
        };
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue {
                force_flush: false,
                pending: VecDeque::new(),
                in_flight: 0,
                in_flight_oldest: None,
                bytes: 0,
                retry_at: None,
                transient_delay: TRANSIENT_RETRY_BASE,
                health,
            }),
            wake: Condvar::new(),
            accepting: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            rejected: AtomicU64::new(0),
            config,
        });
        let (started_tx, started_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let worker = shared.clone();
        let thread = std::thread::Builder::new()
            .name("kunato-history".into())
            .spawn(move || {
                match Store::open_cancellable(storage, worker.cancel.clone()) {
                    Ok(mut store) => {
                        {
                            let mut queue = worker.lock();
                            if !worker.stopping.load(Ordering::Acquire) {
                                queue.health.state = WriterState::Running;
                                worker.accepting.store(true, Ordering::Release);
                            }
                        }
                        if started_tx.send(Ok(())).is_ok() {
                            run(&worker, &mut store);
                        }
                    }
                    Err(error) => {
                        worker.fail(error.clone());
                        let _ = started_tx.send(Err(error));
                    }
                }
                worker.accepting.store(false, Ordering::Release);
                let _ = done_tx.send(());
            })?;
        let writer = Self {
            shared,
            done: Some(done_rx),
            thread: Some(thread),
        };
        match tokio::time::timeout(Duration::from_secs(5), started_rx).await {
            Ok(Ok(Ok(()))) => Ok(writer),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(Error::WorkerStopped),
            Err(_) => {
                writer.shared.cancel.store(true, Ordering::Release);
                Err(Error::StartupTimeout)
            }
        }
    }

    /// Performs bounded validation/encoding and a try-lock; never waits for disk or queue capacity.
    pub fn try_submit(&self, batch: WriteBatch) -> Result<Receipt, SubmitError> {
        let submit = || {
            if !self.shared.accepting.load(Ordering::Acquire) {
                return Err(SubmitError::Closed);
            }
            let prepared = PreparedBatch::new(&batch).map_err(SubmitError::Invalid)?;
            if prepared.bytes > self.shared.config.max_batch_bytes
                || prepared.records > self.shared.config.max_batch_records
            {
                return Err(SubmitError::Invalid(Error::Invalid(
                    "submission exceeds writer transaction limits",
                )));
            }
            let mut queue = match self.shared.queue.try_lock() {
                Ok(queue) => queue,
                Err(std::sync::TryLockError::WouldBlock) => return Err(SubmitError::Contended),
                Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            };
            if !self.shared.accepting.load(Ordering::Acquire) {
                return Err(SubmitError::Closed);
            }
            if queue.pending.len() + queue.in_flight >= self.shared.config.max_queue_items
                || queue.bytes.saturating_add(prepared.bytes) > self.shared.config.max_queue_bytes
            {
                return Err(SubmitError::Full);
            }
            let (completion, receipt) = oneshot::channel();
            queue.bytes += prepared.bytes;
            queue.pending.push_back(Pending {
                batch: prepared,
                queued_at: Instant::now(),
                completion,
            });
            queue.health.accepted_batches = queue.health.accepted_batches.saturating_add(1);
            self.shared.wake.notify_one();
            Ok(Receipt(receipt))
        };
        let result = submit();
        if result.is_err() {
            self.shared.rejected.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    pub fn health(&self) -> Health {
        self.shared.health()
    }

    /// Expedite queued batches without waiting for their SQLite commit.
    pub fn request_flush(&self) {
        self.shared.lock().force_flush = true;
        self.shared.wake.notify_one();
    }

    pub async fn shutdown(mut self, timeout: Duration) -> Result<ShutdownReport, Error> {
        validate_duration(timeout, Duration::from_secs(30))?;
        self.shared.stop();
        let done = self.done.take().ok_or(Error::WorkerStopped)?;
        let timed_out = tokio::time::timeout(timeout, done).await.is_err();
        if timed_out {
            self.shared.cancel.store(true, Ordering::Release);
            self.shared.wake.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            if timed_out {
                let grace = Instant::now() + Duration::from_millis(100);
                while !thread.is_finished() && Instant::now() < grace {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
        Ok(ShutdownReport {
            timed_out,
            health: self.health(),
        })
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.shared.stop();
    }
}

/// The pending batches that fit one SQLite transaction, their flush deadline,
/// and whether the queue is already full enough to commit immediately.
struct Grouped {
    count: usize,
    due: Option<Instant>,
    threshold: bool,
}

/// Pure selection over the queue contents; the caller keeps the mutex guard.
fn group_batches(pending: &VecDeque<Pending>, config: &WriterConfig) -> Grouped {
    let mut records = 0_usize;
    let mut bytes = 0_usize;
    let mut count = 0;
    let mut due: Option<Instant> = None;
    for pending in pending {
        if records + pending.batch.records > config.max_batch_records
            || bytes + pending.batch.bytes > config.max_batch_bytes
        {
            break;
        }
        records += pending.batch.records;
        bytes += pending.batch.bytes;
        count += 1;
        let delay = if pending.batch.has_events {
            config.event_flush
        } else {
            config.metric_flush
        };
        let deadline = pending.queued_at + delay;
        due = Some(due.map_or(deadline, |current| current.min(deadline)));
    }
    Grouped {
        count,
        due,
        threshold: count < pending.len()
            || records >= config.max_batch_records
            || bytes >= config.max_batch_bytes,
    }
}

fn run(shared: &Shared, store: &mut Store) {
    let mut last_attempt: Option<Instant> = None;
    let mut maintenance_due = Instant::now();
    let mut maintenance_pending = true;
    loop {
        let pending = {
            let mut queue = shared.lock();
            loop {
                if shared.cancel.load(Ordering::Acquire) {
                    drop(queue);
                    shared.fail(Error::Cancelled);
                    return;
                }
                let stopping = shared.stopping.load(Ordering::Acquire);
                if stopping {
                    queue.health.state = WriterState::Stopping;
                }
                if !stopping
                    && maintenance_pending
                    && Instant::now() >= maintenance_due
                    && last_attempt
                        .is_some_and(|last| last.elapsed() >= shared.config.min_commit_interval)
                {
                    break Vec::new();
                }
                if queue.pending.is_empty() {
                    queue.force_flush = false;
                    if stopping && !maintenance_pending {
                        queue.health.state = WriterState::Stopped;
                        return;
                    }
                    let now = Instant::now();
                    if stopping || now >= maintenance_due {
                        break Vec::new();
                    }
                    let (next, _) = shared
                        .wake
                        .wait_timeout(queue, maintenance_due - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    queue = next;
                    continue;
                }
                let grouped = group_batches(&queue.pending, &shared.config);
                let mut deadline = if stopping || grouped.threshold || queue.force_flush {
                    Instant::now()
                } else {
                    grouped.due.unwrap_or_else(Instant::now)
                };
                if !stopping && let Some(last) = last_attempt {
                    deadline = deadline.max(last + shared.config.min_commit_interval);
                }
                if !stopping && let Some(retry_at) = queue.retry_at {
                    deadline = deadline.max(retry_at);
                }
                let now = Instant::now();
                if !stopping && deadline > now && maintenance_due <= now {
                    break Vec::new();
                }
                if deadline > now {
                    let (next, _) = shared
                        .wake
                        .wait_timeout(queue, deadline.min(maintenance_due) - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    queue = next;
                    continue;
                }
                let items: Vec<_> = queue.pending.drain(..grouped.count).collect();
                queue.in_flight = items.len();
                queue.in_flight_oldest = items.first().map(|pending| pending.queued_at);
                break items;
            }
        };
        if pending.is_empty() {
            // Maintenance shares the owned writer thread, never its queue lock.
            match store.maintain() {
                Ok(report) => {
                    maintenance_pending = report.more_work;
                    maintenance_due = Instant::now()
                        + if report.more_work {
                            shared
                                .config
                                .min_commit_interval
                                .max(Duration::from_millis(10))
                        } else {
                            Duration::from_secs(300)
                        };
                    let mut queue = shared.lock();
                    queue.health.maintenance = Some(report);
                    queue.health.maintenance_error = None;
                }
                Err(error @ (Error::Busy | Error::OperationTimeout)) => {
                    maintenance_pending = true;
                    maintenance_due = Instant::now() + Duration::from_secs(1);
                    shared.lock().health.maintenance_error = Some(error);
                }
                Err(error) => {
                    shared.fail(error);
                    return;
                }
            }
            continue;
        }
        // All SQLite work happens after releasing the queue mutex.
        let queued_at: Vec<Instant> = pending.iter().map(|pending| pending.queued_at).collect();
        let (batches, completions): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .map(|pending| (pending.batch, pending.completion))
            .unzip();
        last_attempt = Some(Instant::now());
        let retry_deadline = Instant::now() + store.config.operation_timeout;
        let mut result = store.write_many(&batches);
        for _ in 0..3 {
            if result != Err(Error::Busy)
                || shared.cancel.load(Ordering::Acquire)
                || Instant::now() >= retry_deadline
                || Instant::now() + store.config.busy_timeout >= retry_deadline
            {
                break;
            }
            result = store.write_many(&batches);
        }
        let mut queue = shared.lock();
        queue.in_flight = 0;
        queue.in_flight_oldest = None;
        match result {
            Ok(outcomes) => {
                queue.retry_at = None;
                queue.transient_delay = TRANSIENT_RETRY_BASE;
                maintenance_pending = true;
                maintenance_due = Instant::now() + shared.config.min_commit_interval;
                queue.health.last_persisted_at_ms = Some(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .min(u128::from(u64::MAX)) as u64,
                );
                for batch in &batches {
                    queue.bytes = queue.bytes.saturating_sub(batch.bytes);
                }
                for (completion, outcome) in completions.into_iter().zip(outcomes) {
                    match outcome {
                        Ok(report) => {
                            if report.replayed || report.stale {
                                queue.health.replayed_batches =
                                    queue.health.replayed_batches.saturating_add(1);
                            } else {
                                queue.health.committed_batches =
                                    queue.health.committed_batches.saturating_add(1);
                            }
                            let _ = completion.send(Ok(report));
                        }
                        Err(error) => {
                            queue.health.failed_batches =
                                queue.health.failed_batches.saturating_add(1);
                            queue.health.last_error = Some(error.clone());
                            let _ = completion.send(Err(error));
                        }
                    }
                }
            }
            // A lock timeout or a slow-disk operation timeout is transient: the
            // transaction rolled back, so the batches go back to the front of
            // the queue and are retried after a growing backoff. The writer
            // stays running; a persistently slow store keeps failing visibly
            // in health instead of silently stopping all persistence.
            Err(error @ (Error::Busy | Error::OperationTimeout)) => {
                queue.health.transient_retries = queue.health.transient_retries.saturating_add(1);
                queue.health.last_error = Some(error);
                queue.retry_at = Some(Instant::now() + queue.transient_delay);
                queue.transient_delay = (queue.transient_delay * 2).min(TRANSIENT_RETRY_MAX);
                let requeued: Vec<_> = batches
                    .into_iter()
                    .zip(completions)
                    .zip(queued_at)
                    .map(|((batch, completion), queued_at)| Pending {
                        batch,
                        queued_at,
                        completion,
                    })
                    .collect();
                for pending in requeued.into_iter().rev() {
                    queue.pending.push_front(pending);
                }
            }
            Err(error) => {
                queue.health.failed_batches = queue
                    .health
                    .failed_batches
                    .saturating_add(completions.len() as u64);
                queue.health.last_error = Some(error.clone());
                for batch in &batches {
                    queue.bytes = queue.bytes.saturating_sub(batch.bytes);
                }
                for completion in completions {
                    let _ = completion.send(Err(error.clone()));
                }
                drop(queue);
                shared.fail(error);
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::model::{Checkpoint, SourceIdentity, WriteBatch};

    fn batch(sequence: u64) -> WriteBatch {
        WriteBatch {
            checkpoint: Checkpoint {
                source: SourceIdentity {
                    instance: "writer-test".into(),
                    generation: "generation".into(),
                },
                sequence,
                cursor: None,
                snapshot: None,
            },
            events: Vec::new(),
            metrics: Vec::new(),
            sessions: Vec::new(),
        }
    }

    fn fast_writer() -> WriterConfig {
        WriterConfig {
            event_flush: Duration::from_millis(1),
            metric_flush: Duration::from_millis(1),
            min_commit_interval: Duration::from_millis(5),
            ..WriterConfig::default()
        }
    }

    /// A held `BEGIN IMMEDIATE` on a second connection makes every writer
    /// commit fail with `Busy` until the lock is released. The writer must
    /// requeue the batch and recover instead of stopping permanently.
    #[tokio::test]
    async fn a_transient_busy_failure_requeues_and_recovers_instead_of_stopping() {
        let temp = tempfile::tempdir().expect("tempdir");
        let storage = StorageConfig::new(temp.path().join("history"));
        let writer = Writer::start(storage.clone(), fast_writer())
            .await
            .expect("writer");

        let holder =
            rusqlite::Connection::open(storage.directory.join("history.sqlite3")).expect("holder");
        holder
            .busy_timeout(Duration::from_millis(500))
            .expect("busy");
        // The writer thread may be committing its startup maintenance while
        // the holder takes the lock; wait for that window to close.
        let holder_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match holder.execute_batch("BEGIN IMMEDIATE") {
                Ok(()) => break,
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::DatabaseBusy =>
                {
                    assert!(
                        Instant::now() < holder_deadline,
                        "could not take the exclusive lock"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("immediate lock: {error}"),
            }
        }

        let mut receipt = writer.try_submit(batch(1)).expect("submit");
        writer.request_flush();

        let until = Instant::now() + Duration::from_secs(10);
        while writer.health().transient_retries == 0 {
            assert!(Instant::now() < until, "writer never observed the lock");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let health = writer.health();
        assert_eq!(health.state, WriterState::Running);
        assert!(receipt.try_result().is_none(), "the outcome stays pending");

        holder.execute_batch("COMMIT").expect("release");
        receipt
            .wait(Duration::from_secs(10))
            .await
            .expect("retried write");

        let health = writer.health();
        assert_eq!(health.state, WriterState::Running);
        assert!(health.last_persisted_at_ms.is_some());
        assert!(writer.try_submit(batch(2)).is_ok(), "admission continues");
        writer.shutdown(Duration::from_secs(2)).await.expect("stop");

        let mut store = Store::open(storage).expect("store");
        assert_eq!(
            store
                .checkpoint(&batch(2).checkpoint.source)
                .expect("checkpoint")
                .expect("row")
                .sequence,
            2
        );
    }
}
