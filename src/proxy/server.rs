use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, EXPECT, HOST,
    HeaderMap, HeaderValue, TRANSFER_ENCODING, UPGRADE,
};
use http::{Request, Response, StatusCode};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use socket2::{Domain, Protocol as SocketProtocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::acme::{ACME_TLS_ALPN, AcmeService};
use crate::admin_access::{AdminAccessState, Decision as AdminAccessDecision};
use crate::client_ip::ClientSource;
use crate::config::{BodyInspection, CompiledConfig, SamlInspection, UploadInspection};
use crate::error::Error;
use crate::error_page;
use crate::geoip::CountryPolicyDecision;
use crate::maintenance::MaintenanceState;
use crate::metrics::Metrics;
use crate::protection::{
    BehaviorSignal, ConnectionGuard, Decision, GravityDecision, ProtectionState, SequenceFlag,
    SequenceKind, normalize_ip, tracking_key,
};
use crate::proxy::client::UpstreamClient;
use crate::proxy::forward::{self, HttpError};
use crate::proxy::websocket::{self, Upgrade};
use crate::proxy::{
    BodyExt, BoxError, PrefixBody, ProxyBody, full_body, settle_body_end, with_bytes_guard,
};
use crate::proxy::{http3, tls};
use crate::request_view::RequestView;
use crate::rules::eval;
use crate::snapshot::Snapshot;

const RAW_503: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Longest HTTP method Kunato forwards. Registered methods top out at
/// `BASELINE-CONTROL` (16 bytes) and vendor extension methods at roughly the
/// same size, so 32 bytes leaves room without admitting a method an origin
/// might store in a fixed buffer or splice back into a request line.
const MAX_METHOD_BYTES: usize = 32;

/// Process-wide budget for buffers held by body inspection. A request or
/// response reserves a worst-case share before it starts buffering, so a burst
/// of concurrent bodies cannot grow the process without bound.
const INSPECTION_BUDGET_BYTES: usize = 256 * 1024 * 1024;
/// A single source may hold at most this much of the process-wide budget. One
/// maximum-size (8 MiB) body needs 64 MiB for its decoded worst case, so this
/// still admits a single large upload while preventing one client from
/// reserving every slot.
pub(crate) const SOURCE_INSPECTION_BUDGET_BYTES: usize = INSPECTION_BUDGET_BYTES / 3;
pub(crate) const REQUEST_INSPECTION_FACTOR: usize = 8;
/// Bodies at or above this size require a rule-evaluation CPU permit. Small
/// requests evaluate in microseconds and stay on the normal path; a burst of
/// maximum-size bodies is shed with `503` instead of starting one full scan per
/// worker.
const RULE_EVALUATION_PERMIT_BYTES: usize = 64 * 1024;
const RESPONSE_INSPECTION_FACTOR: usize = 3;
/// A response with body rules reserves its whole prefix worst case up front,
/// with this floor so a tiny configured limit still reserves a usable share.
/// Requests do not use a floor: they reserve only the bytes actually buffered,
/// because a stalled body would otherwise hold a fixed share of the budget for
/// the whole `body_read` deadline.
const MIN_RESPONSE_INSPECTION_RESERVATION: usize = 64 * 1024;

/// CPU-bound upload inspection is moved to the blocking pool. Cap the number
/// of concurrent jobs at the available parallelism so a burst of large
/// archives cannot oversubscribe every CPU while the async workers wait.
fn upload_inspection_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(4)
        .clamp(1, 32)
}

/// Request-phase rule evaluation is CPU-bound; a permit per worker keeps a
/// burst of maximum-size bodies from starting a full scan on every thread at
/// once. The same bound as upload inspection is enough: both consume the same
/// CPU budget and share the request inspection reservation.
fn rule_evaluation_concurrency() -> usize {
    upload_inspection_concurrency()
}

pub(crate) struct InspectionBudget {
    reserved: AtomicUsize,
    /// Outstanding reservations per source. The map only contains sources with
    /// a live guard, so it stays proportional to in-flight inspections.
    per_source: std::sync::Mutex<HashMap<IpAddr, usize>>,
}

impl InspectionBudget {
    pub(crate) fn new() -> Self {
        Self {
            reserved: AtomicUsize::new(0),
            per_source: std::sync::Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub(crate) fn reserve(self: &Arc<Self>, bytes: usize) -> Option<InspectionGuard> {
        self.reserve_inner(None, bytes)
    }

    pub(crate) fn reserve_for_key(
        self: &Arc<Self>,
        key: IpAddr,
        bytes: usize,
    ) -> Option<InspectionGuard> {
        self.reserve_inner(Some(key), bytes)
    }

    #[cfg(test)]
    pub(crate) fn reserve_for(
        self: &Arc<Self>,
        source: IpAddr,
        bytes: usize,
    ) -> Option<InspectionGuard> {
        self.reserve_for_key(normalize_ip(source), bytes)
    }

    fn reserve_inner(
        self: &Arc<Self>,
        source: Option<IpAddr>,
        bytes: usize,
    ) -> Option<InspectionGuard> {
        if !self.add(bytes) {
            return None;
        }
        if let Some(source) = source
            && !self.add_source(source, bytes)
        {
            self.subtract(bytes);
            return None;
        }
        Some(InspectionGuard {
            budget: Arc::clone(self),
            source,
            bytes: AtomicUsize::new(bytes),
            decoy_reclaim: None,
        })
    }

    fn add(&self, bytes: usize) -> bool {
        add_bounded(&self.reserved, bytes, INSPECTION_BUDGET_BYTES)
    }

    fn subtract(&self, bytes: usize) {
        self.reserved.fetch_sub(bytes, Ordering::AcqRel);
    }

    fn add_source(&self, source: IpAddr, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut sources = self
            .per_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = sources.get(&source).copied().unwrap_or(0);
        let Some(next) = current.checked_add(bytes) else {
            return false;
        };
        if next > SOURCE_INSPECTION_BUDGET_BYTES {
            return false;
        }
        sources.insert(source, next);
        true
    }

    fn subtract_source(&self, source: IpAddr, bytes: usize) {
        let mut sources = self
            .per_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(current) = sources.get_mut(&source) {
            *current = current.saturating_sub(bytes);
            if *current == 0 {
                sources.remove(&source);
            }
        }
    }
}

fn add_bounded(counter: &AtomicUsize, bytes: usize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(bytes) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

pub(crate) struct InspectionGuard {
    budget: Arc<InspectionBudget>,
    /// Source that owns this reservation, when the caller supplied one.
    source: Option<IpAddr>,
    /// Shared so a guard attached to a body stream can still release the
    /// reservation once the decoded buffers are gone, without waiting for the
    /// stream to finish.
    bytes: AtomicUsize,
    decoy_reclaim: Option<crate::decoy::Reclaim>,
}

impl InspectionGuard {
    fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    pub(crate) fn grow(&mut self, additional: usize) -> bool {
        if self.try_grow(additional) {
            return true;
        }
        self.decoy_reclaim
            .as_ref()
            .is_some_and(|reclaim| reclaim.release())
            && self.try_grow(additional)
    }

    /// Raise the reservation to `target` bytes, leaving it unchanged when it
    /// already reserves more.
    pub(crate) fn grow_to(&mut self, target: usize) -> bool {
        if target <= self.bytes() {
            return true;
        }
        self.grow(target - self.bytes())
    }

    pub(crate) fn attach_decoy(&mut self, reclaim: crate::decoy::Reclaim) {
        self.decoy_reclaim = Some(reclaim);
    }

    fn try_grow(&mut self, additional: usize) -> bool {
        if additional == 0 {
            return true;
        }
        if !self.budget.add(additional) {
            return false;
        }
        if let Some(source) = self.source
            && !self.budget.add_source(source, additional)
        {
            self.budget.subtract(additional);
            return false;
        }
        self.bytes.fetch_add(additional, Ordering::AcqRel);
        true
    }

    /// Release the reservation above `target` immediately. Inspection reserves
    /// a worst case before decoding, but only the buffers it actually keeps
    /// should stay reserved while a slow client drains the response.
    pub(crate) fn shrink_to(&self, target: usize) {
        let mut current = self.bytes.load(Ordering::Acquire);
        loop {
            if target >= current {
                return;
            }
            match self
                .bytes
                .compare_exchange(current, target, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    let released = current - target;
                    if let Some(source) = self.source {
                        self.budget.subtract_source(source, released);
                    }
                    self.budget.reserved.fetch_sub(released, Ordering::AcqRel);
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for InspectionGuard {
    fn drop(&mut self) {
        let bytes = self.bytes.load(Ordering::Relaxed);
        if let Some(source) = self.source {
            self.budget.subtract_source(source, bytes);
        }
        self.budget.reserved.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Non-blocking streaming body tap that observes up to
/// [`crate::jwt::RESPONSE_OBSERVE_LIMIT_BYTES`] of a 2xx upstream response
/// body as frames flow to the client, without delaying response headers or
/// stalling streaming/dripping responses.
struct JwtObserveState {
    observer: Arc<crate::jwt::JwtOriginObserver>,
    origin: String,
    reflected: std::collections::HashSet<String>,
    buf: Vec<u8>,
}

struct JwtObserveBody {
    inner: ProxyBody,
    done: std::sync::atomic::AtomicBool,
    state: std::sync::Mutex<Option<JwtObserveState>>,
}

impl JwtObserveBody {
    fn new(
        inner: ProxyBody,
        observer: Arc<crate::jwt::JwtOriginObserver>,
        origin: String,
        reflected: std::collections::HashSet<String>,
    ) -> Self {
        Self {
            inner,
            done: std::sync::atomic::AtomicBool::new(false),
            state: std::sync::Mutex::new(Some(JwtObserveState {
                observer,
                origin,
                reflected,
                buf: Vec::new(),
            })),
        }
    }

    fn flush_observation(&self) {
        if self.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(state) = state
            && !state.buf.is_empty()
        {
            state
                .observer
                .observe_response_body(&state.origin, &state.reflected, &state.buf);
        }
    }
}

impl Body for JwtObserveBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if !self.done.load(Ordering::Acquire) {
            match &poll {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        let mut finished = false;
                        if let Some(state) = self
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_mut()
                        {
                            let room = crate::jwt::RESPONSE_OBSERVE_LIMIT_BYTES
                                .saturating_sub(state.buf.len());
                            let take = room.min(data.len());
                            if take > 0 {
                                state.buf.extend_from_slice(&data[..take]);
                            }
                            if state.buf.len() >= crate::jwt::RESPONSE_OBSERVE_LIMIT_BYTES
                                || self.inner.is_end_stream()
                            {
                                finished = true;
                            }
                        }
                        if finished {
                            self.flush_observation();
                        }
                    }
                }
                Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                    self.flush_observation();
                }
                Poll::Pending => {}
            }
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for JwtObserveBody {
    fn drop(&mut self) {
        self.flush_observation();
    }
}

const ORIGIN_HTML_OBSERVE_PREFIX_BYTES: usize = 4096;
const ORIGIN_HTML_OBSERVE_MAX_LEN: usize = 1024 * 1024;

struct DeferredSpaBehavior {
    context: Context,
    config: Arc<CompiledConfig>,
    source: ClientSource,
    method: http::Method,
    path: String,
    req_headers: HeaderMap,
}

struct OriginHtmlObserveState {
    runtime: Arc<crate::decoy::Runtime>,
    status: StatusCode,
    path: String,
    headers: HeaderMap,
    prefix: Vec<u8>,
    total_len: usize,
    overflowed: bool,
    deferred_behavior: Option<DeferredSpaBehavior>,
}

/// Non-blocking streaming body tap for uncompressed `200 text/html` responses
/// on the fast non-response-rule path. Learns the upstream stack and root SPA
/// shell without buffering or delaying frames, and optionally completes
/// `behavior.enumeration` soft-404 accounting once the body finishes.
struct OriginHtmlObserveBody {
    inner: ProxyBody,
    done: std::sync::atomic::AtomicBool,
    state: std::sync::Mutex<Option<OriginHtmlObserveState>>,
}

impl OriginHtmlObserveBody {
    fn new(
        inner: ProxyBody,
        runtime: Arc<crate::decoy::Runtime>,
        status: StatusCode,
        path: String,
        headers: HeaderMap,
        deferred_behavior: Option<DeferredSpaBehavior>,
    ) -> Self {
        Self {
            inner,
            done: std::sync::atomic::AtomicBool::new(false),
            state: std::sync::Mutex::new(Some(OriginHtmlObserveState {
                runtime,
                status,
                path,
                headers,
                prefix: Vec::new(),
                total_len: 0,
                overflowed: false,
                deferred_behavior,
            })),
        }
    }

    fn flush_observation(&self) {
        if self.done.swap(true, Ordering::AcqRel) {
            return;
        }
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(state) = state else {
            return;
        };
        if !state.prefix.is_empty() {
            state.runtime.observe_origin_html_body(
                state.status,
                &state.path,
                &state.headers,
                &state.prefix,
                state.total_len,
                state.overflowed,
            );
        }
        if let Some(behavior) = state.deferred_behavior {
            let soft_404 = !state.prefix.is_empty()
                && state.runtime.matches_spa_shell(
                    state.status,
                    &state.path,
                    &state.headers,
                    &state.prefix,
                    state.total_len,
                    state.overflowed,
                );
            record_behavior_fields(
                &behavior.context,
                behavior.source,
                None,
                &behavior.method,
                &behavior.path,
                &behavior.req_headers,
                state.status,
                &behavior.config,
                soft_404,
            );
        }
    }
}

impl Body for OriginHtmlObserveBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let poll = Pin::new(&mut self.inner).poll_frame(cx);
        if !self.done.load(Ordering::Acquire) {
            match &poll {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(data) = frame.data_ref() {
                        let mut finished = false;
                        if let Some(state) = self
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_mut()
                        {
                            let room =
                                ORIGIN_HTML_OBSERVE_PREFIX_BYTES.saturating_sub(state.prefix.len());
                            let take = room.min(data.len());
                            if take > 0 {
                                state.prefix.extend_from_slice(&data[..take]);
                            }
                            state.total_len = state.total_len.saturating_add(data.len());
                            if state.total_len > ORIGIN_HTML_OBSERVE_MAX_LEN {
                                state.overflowed = true;
                                finished = true;
                            } else if self.inner.is_end_stream() {
                                finished = true;
                            }
                        }
                        if finished {
                            self.flush_observation();
                        }
                    }
                }
                Poll::Ready(None) | Poll::Ready(Some(Err(_))) => {
                    self.flush_observation();
                }
                Poll::Pending => {}
            }
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for OriginHtmlObserveBody {
    fn drop(&mut self) {
        self.flush_observation();
    }
}

fn request_inspection_bytes(config: &CompiledConfig, raw_bytes: usize) -> usize {
    raw_bytes
        .min(config.limits.max_body_bytes)
        .saturating_mul(REQUEST_INSPECTION_FACTOR)
}

fn grow_inspection_to(inspection: &mut InspectionGuard, target: usize) -> bool {
    if target <= inspection.bytes() {
        return true;
    }
    inspection.grow(target - inspection.bytes())
}

/// Reserve the raw bytes buffered so far. This is deliberately unmultiplied:
/// the decoded forms may not be materialized at all (for a streamed body or a
/// request with no body rules), and reserving their worst case here would let
/// a few slow bodies exhaust the process-wide budget.
pub(crate) fn grow_request_inspection_raw(
    inspection: &mut InspectionGuard,
    config: &CompiledConfig,
    observed_bytes: usize,
) -> bool {
    let target = observed_bytes.min(config.limits.max_body_bytes);
    grow_inspection_to(inspection, target)
}

/// Per-stream streaming state tracked inside `ConnectionActivity` so a single
/// flow-control-stalled HTTP/2 stream cannot outlive `connection_idle` or
/// `timeouts.response_body` just because another stream on the same connection
/// stays active.
struct StreamActivity {
    last_progress: tokio::time::Instant,
    deadline: Option<tokio::time::Instant>,
}

/// Request activity for one multiplexed connection. The idle watchdog observes
/// it so a client that completes the handshake (or answers keep-alive pings)
/// without ever sending a request, or that stalls a response stream by
/// withholding flow-control credits, cannot hold a connection slot or
/// inspection reservation forever.
pub(crate) struct ConnectionActivity {
    active: AtomicUsize,
    requests: AtomicU64,
    next_stream_id: AtomicU64,
    streams: std::sync::Mutex<std::collections::HashMap<u64, StreamActivity>>,
    changed: watch::Sender<u64>,
}

impl ConnectionActivity {
    pub(crate) fn new() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            active: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            next_stream_id: AtomicU64::new(1),
            streams: std::sync::Mutex::new(std::collections::HashMap::new()),
            changed,
        }
    }

    pub(crate) fn start(self: &Arc<Self>) -> ActiveRequest {
        self.active.fetch_add(1, Ordering::AcqRel);
        self.notify();
        ActiveRequest {
            activity: Arc::clone(self),
            counted: true,
            stream_id: None,
        }
    }

    fn notify(&self) {
        let requests = self.requests.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.changed.send(requests);
    }

    fn earliest_stream_expiry(&self, idle: Duration) -> Option<tokio::time::Instant> {
        let streams = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams
            .values()
            .map(|entry| match entry.deadline {
                Some(deadline) => (entry.last_progress + idle).min(deadline),
                None => entry.last_progress + idle,
            })
            .min()
    }

    fn has_streaming(&self) -> bool {
        !self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}

pub(crate) struct ActiveRequest {
    activity: Arc<ConnectionActivity>,
    counted: bool,
    stream_id: Option<u64>,
}

impl ActiveRequest {
    /// Transition from an in-flight service call (bounded by `body_read` and
    /// `upstream_response`) to response-body streaming, where forward progress
    /// depends on the client draining frames within the idle timeout and, when
    /// set, the total `response_body` deadline (`None` for long-lived SSE).
    pub(crate) fn into_streaming(mut self, response_body_timeout: Option<Duration>) -> Self {
        if self.counted {
            let now = tokio::time::Instant::now();
            let id = self.activity.next_stream_id.fetch_add(1, Ordering::Relaxed);
            {
                let mut streams = self
                    .activity
                    .streams
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                streams.insert(
                    id,
                    StreamActivity {
                        last_progress: now,
                        deadline: response_body_timeout.map(|timeout| now + timeout),
                    },
                );
            }
            self.stream_id = Some(id);
            self.counted = false;
            self.activity.active.fetch_sub(1, Ordering::AcqRel);
            self.activity.notify();
        }
        self
    }

    pub(crate) fn record_progress(&self) {
        if let Some(id) = self.stream_id {
            let mut streams = self
                .activity
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = streams.get_mut(&id) {
                entry.last_progress = tokio::time::Instant::now();
            }
        }
        self.activity.notify();
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        if let Some(id) = self.stream_id.take() {
            let mut streams = self
                .activity
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            streams.remove(&id);
        }
        if self.counted {
            self.activity.active.fetch_sub(1, Ordering::AcqRel);
        }
        self.activity.notify();
    }
}

/// Tracks response-body progress on an HTTP/2 stream: each frame pulled by the
/// transport resets that stream's idle watchdog, while a stream whose client
/// stops granting flow-control window credits times out after `connection_idle`
/// (or `timeouts.response_body`) even if other streams remain active.
struct ActivityBody {
    inner: ProxyBody,
    active: ActiveRequest,
}

impl ActivityBody {
    fn new(
        inner: ProxyBody,
        active: ActiveRequest,
        response_body_timeout: Option<Duration>,
    ) -> Self {
        Self {
            inner,
            active: active.into_streaming(response_body_timeout),
        }
    }
}

impl Body for ActivityBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(polled, Poll::Ready(Some(Ok(_)))) {
            this.active.record_progress();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Resolves when a multiplexed connection either:
/// - has no request in flight and no active streams for `first_request` / `idle`, or
/// - has any streaming response whose per-stream progress stalls past `idle` or
///   whose total duration exceeds `timeouts.response_body`.
pub(crate) async fn connection_is_idle(
    activity: Arc<ConnectionActivity>,
    first_request: Duration,
    idle: Duration,
) {
    let mut changed = activity.changed.subscribe();
    loop {
        let seen = *changed.borrow_and_update();
        let now = tokio::time::Instant::now();
        let stream_expiry = activity.earliest_stream_expiry(idle);
        if let Some(expiry) = stream_expiry
            && expiry <= now
        {
            return;
        }
        let idle_deadline =
            if activity.active.load(Ordering::Acquire) == 0 && !activity.has_streaming() {
                let timeout = if activity.requests.load(Ordering::Acquire) == 0 {
                    first_request
                } else {
                    idle
                };
                Some(now + timeout)
            } else {
                None
            };
        let next_wakeup = match (stream_expiry, idle_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        match next_wakeup {
            Some(deadline) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {
                        let now = tokio::time::Instant::now();
                        if activity
                            .earliest_stream_expiry(idle)
                            .is_some_and(|expiry| expiry <= now)
                        {
                            return;
                        }
                        if activity.active.load(Ordering::Acquire) == 0
                            && !activity.has_streaming()
                            && *changed.borrow() == seen
                        {
                            return;
                        }
                    }
                    result = changed.changed() => {
                        if result.is_err() {
                            return;
                        }
                    }
                }
            }
            None => {
                if changed.changed().await.is_err() {
                    return;
                }
            }
        }
    }
}

/// HTTP/2 connections are pinged after this much idle time and closed when the
/// pings go unanswered, so idle clients cannot hold connection slots forever.
const H2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol {
    Http1,
    Http2,
}

#[derive(Clone)]
enum TlsMode {
    Plain,
    Static(tokio_rustls::TlsAcceptor),
}

impl TlsMode {
    /// The response a connection-level rejection can write before any
    /// protocol work. A TLS socket cannot carry HTTP before its handshake, and
    /// completing that handshake for a connection the budget rejected would
    /// defeat the check, so TLS rejections close without writing.
    fn rejection_response(&self) -> Option<&'static [u8]> {
        matches!(self, Self::Plain).then_some(RAW_503)
    }
}

#[derive(Clone)]
pub struct Context {
    config: Arc<Snapshot<CompiledConfig>>,
    client: Arc<Snapshot<UpstreamClient>>,
    protection: Arc<ProtectionState>,
    metrics: Arc<Metrics>,
    maintenance: Arc<MaintenanceState>,
    admin_access: Arc<AdminAccessState>,
    inspection: Arc<InspectionBudget>,
    upload_slots: Arc<Semaphore>,
    /// Concurrency limit for request-phase rule evaluation. Regex matching is
    /// CPU-bound and linear but a large body times every body rule can keep a
    /// worker busy, so a saturated pool sheds load with `503` instead of
    /// letting every worker start another full-body scan.
    rule_slots: Arc<Semaphore>,
    jwt_observer: Arc<crate::jwt::JwtOriginObserver>,
    tls: TlsMode,
    scheme: &'static str,
    alt_svc: Option<HeaderValue>,
}

impl Context {
    pub(crate) fn observations(&self) -> Arc<crate::observations::Observations> {
        Arc::clone(&self.metrics.observations)
    }
    pub fn config(&self) -> Arc<CompiledConfig> {
        self.config.load()
    }

    /// The live configuration handle, for tasks that outlive one request and
    /// must follow hot reloads (WebSocket tunnels).
    pub(crate) fn config_snapshot(&self) -> Arc<Snapshot<CompiledConfig>> {
        Arc::clone(&self.config)
    }

    /// Return an upstream client built for the snapshot's connect timeout,
    /// rebuilding it after a hot reload changed the timeout.
    pub(crate) fn client_for(&self, config: &CompiledConfig) -> Arc<UpstreamClient> {
        let current = self.client.load();
        if current.connect_timeout() == config.timeouts.upstream_connect {
            return current;
        }
        // A request that started before a reload still holds the previous
        // snapshot. Letting it rebuild the client would make it race with
        // requests from the new snapshot and churn the connection pool until
        // the last in-flight request finished, so only the current snapshot
        // may replace it.
        let latest = self.config.load();
        if !std::ptr::eq(latest.as_ref(), config) {
            return current;
        }
        drop(current);
        let replacement = Arc::new(UpstreamClient::new(config.timeouts.upstream_connect));
        self.client.store(Arc::clone(&replacement));
        replacement
    }

    pub(crate) fn try_acquire_connection(&self, ip: IpAddr) -> Option<ConnectionGuard> {
        let config = self.config();
        let trusted_proxy = config.client_ip.is_trusted(ip);
        self.protection
            .try_acquire_connection_for_peer(ip, &config.protection, trusted_proxy)
    }

    /// Start a request inspection reservation at zero bytes. The raw prefix
    /// grows it as body bytes actually arrive, so a request that declares a
    /// body and sends nothing holds no share of the shared budget.
    pub(crate) fn reserve_request_inspection(&self, source: IpAddr) -> Option<InspectionGuard> {
        let config = self.config();
        self.inspection
            .reserve_for_key(tracking_key(source, &config.protection), 0)
    }

    /// Reserve the worst-case memory for inspecting one upstream response.
    #[cfg(test)]
    pub(crate) fn reserve_response_inspection(
        &self,
        config: &CompiledConfig,
        source: IpAddr,
        buffer_body: bool,
    ) -> Option<InspectionGuard> {
        self.reserve_response_inspection_for(
            config,
            source,
            buffer_body || config.has_response_body_rules(),
        )
    }

    pub(crate) fn reserve_response_inspection_for(
        &self,
        config: &CompiledConfig,
        source: IpAddr,
        will_buffer_body: bool,
    ) -> Option<InspectionGuard> {
        let bytes = if will_buffer_body {
            config
                .limits
                .max_response_body_bytes
                .saturating_mul(RESPONSE_INSPECTION_FACTOR)
                .max(MIN_RESPONSE_INSPECTION_RESERVATION)
        } else {
            0
        };
        self.inspection
            .reserve_for_key(tracking_key(source, &config.protection), bytes)
    }

    pub(crate) fn record_overloaded(&self) {
        self.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_tls_handshake_error(&self) {
        self.metrics.record_tls_handshake_error();
    }

    pub(crate) fn record_tls_handshake_timeout(&self) {
        self.metrics.record_tls_handshake_timeout();
    }

    pub(crate) fn inspection_budget(&self) -> Arc<InspectionBudget> {
        Arc::clone(&self.inspection)
    }

    pub(crate) fn protection_state(&self) -> Arc<ProtectionState> {
        Arc::clone(&self.protection)
    }

    pub(crate) fn admin_access_state(&self) -> Arc<AdminAccessState> {
        Arc::clone(&self.admin_access)
    }
}

/// Keeps `kunato_upload_inspection_active` accurate even if an inspection
/// panics: the guard is dropped while the blocking task unwinds.
struct UploadInspectionActive(Arc<Metrics>);

impl Drop for UploadInspectionActive {
    fn drop(&mut self) {
        self.0
            .upload_inspection_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct Server {
    listener: TcpListener,
    context: Context,
    http3: Option<quinn::Endpoint>,
}

/// Pre-loaded manual TLS configuration built synchronously in Stage 1 so the
/// private-key directory can be dropped from Landlock Stage 2.
pub struct PreparedManualTls {
    pub server: Arc<rustls::ServerConfig>,
    pub quic: Option<Arc<rustls::ServerConfig>>,
    pub expires: Option<u64>,
}

/// Listening sockets and one-shot manual TLS material prepared synchronously
/// before dropping capabilities and locking down Stage 2.
pub struct PreparedProxySockets {
    pub listener: std::net::TcpListener,
    pub local_addr: SocketAddr,
    pub http3_socket: Option<std::net::UdpSocket>,
    pub manual_tls: Option<PreparedManualTls>,
}

/// Bind a non-blocking TCP listener synchronously. When `dual_stack_wildcard`
/// is true and `addr` is an unspecified IPv6 address (`[::]:port`), binds with
/// `IPV6_V6ONLY = false` and falls back to `0.0.0.0:port` if dual-stack is
/// unavailable.
pub fn bind_tcp_std(
    addr: SocketAddr,
    dual_stack_wildcard: bool,
) -> Result<std::net::TcpListener, Error> {
    let dual_stack = dual_stack_wildcard
        && matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified() && v6.scope_id() == 0);
    if dual_stack {
        match bind_dual_stack_tcp_std(addr.port()) {
            Ok(listener) => return Ok(listener),
            Err(error) => {
                debug!(
                    addr = %addr,
                    error = %error,
                    "dual-stack listener unavailable; falling back to IPv4"
                );
            }
        }
        let fallback = SocketAddr::from(([0, 0, 0, 0], addr.port()));
        return bind_single_tcp_std(fallback);
    }
    bind_single_tcp_std(addr)
}

fn bind_single_tcp_std(addr: SocketAddr) -> Result<std::net::TcpListener, Error> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let bind = || -> std::io::Result<std::net::TcpListener> {
        #[cfg(not(windows))]
        let socket = Socket::new(domain, Type::STREAM.cloexec(), Some(SocketProtocol::TCP))?;
        #[cfg(windows)]
        let socket = Socket::new(domain, Type::STREAM, Some(SocketProtocol::TCP))?;
        #[cfg(not(windows))]
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        socket.listen(128)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    };
    bind().map_err(|source| Error::Bind {
        addr: addr.to_string(),
        source,
    })
}

fn bind_dual_stack_tcp_std(port: u16) -> std::io::Result<std::net::TcpListener> {
    #[cfg(not(windows))]
    let socket = Socket::new(
        Domain::IPV6,
        Type::STREAM.cloexec(),
        Some(SocketProtocol::TCP),
    )?;
    #[cfg(windows)]
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(SocketProtocol::TCP))?;
    socket.set_only_v6(false)?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Bind a UDP socket synchronously for HTTP/3 (QUIC). Dual-stack unspecified
/// IPv6 mirrors [`bind_tcp_std`].
pub fn bind_udp_std(
    addr: SocketAddr,
    dual_stack_wildcard: bool,
) -> Result<std::net::UdpSocket, Error> {
    let dual_stack = dual_stack_wildcard
        && matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified() && v6.scope_id() == 0);
    if dual_stack {
        let attempt = || -> std::io::Result<std::net::UdpSocket> {
            #[cfg(not(windows))]
            let socket = Socket::new(
                Domain::IPV6,
                Type::DGRAM.cloexec(),
                Some(SocketProtocol::UDP),
            )?;
            #[cfg(windows)]
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(SocketProtocol::UDP))?;
            socket.set_only_v6(false)?;
            let unspecified = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port());
            socket.bind(&unspecified.into())?;
            Ok(socket.into())
        };
        if let Ok(socket) = attempt() {
            return Ok(socket);
        }
        let fallback = SocketAddr::from(([0, 0, 0, 0], addr.port()));
        return std::net::UdpSocket::bind(fallback).map_err(|source| Error::Bind {
            addr: fallback.to_string(),
            source,
        });
    }
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let bind = || -> std::io::Result<std::net::UdpSocket> {
        #[cfg(not(windows))]
        let socket = Socket::new(domain, Type::DGRAM.cloexec(), Some(SocketProtocol::UDP))?;
        #[cfg(windows)]
        let socket = Socket::new(domain, Type::DGRAM, Some(SocketProtocol::UDP))?;
        socket.bind(&addr.into())?;
        Ok(socket.into())
    };
    bind().map_err(|source| Error::Bind {
        addr: addr.to_string(),
        source,
    })
}

/// Bind the main listener. An unspecified IPv6 address is bound dual-stack so
/// IPv4 clients keep working regardless of the host's `IPV6_V6ONLY` default;
/// systems without IPv6 fall back to the IPv4 wildcard. Explicit IPv4 and IPv6
/// unicast addresses keep their usual meaning.
async fn bind_listener(addr: SocketAddr) -> Result<TcpListener, Error> {
    let std_listener = bind_tcp_std(addr, true)?;
    TcpListener::from_std(std_listener).map_err(|source| Error::Bind {
        addr: addr.to_string(),
        source,
    })
}

impl Server {
    /// Synchronously bind listening sockets and load one-shot manual TLS
    /// material before dropping capabilities and installing Stage 2 confinement.
    pub fn prepare_sync(config: &CompiledConfig) -> Result<PreparedProxySockets, Error> {
        let listener = bind_tcp_std(config.listen, true)?;
        let local_addr = listener.local_addr().map_err(|source| Error::Bind {
            addr: config.listen.to_string(),
            source,
        })?;
        let manual_tls = match config.tls.as_ref() {
            Some(tls) if tls.acme.is_none() => {
                let (Some(cert_file), Some(key_file)) = (&tls.cert_file, &tls.key_file) else {
                    return Err(Error::Tls(
                        "tls.cert_file and tls.key_file are required unless tls.acme is enabled"
                            .to_owned(),
                    ));
                };
                let server = tls::load_server_config(cert_file, key_file)?;
                let quic = if config.http3.enabled {
                    Some(tls::load_quic_server_config(cert_file, key_file)?)
                } else {
                    None
                };
                let expires = tls::certificate_expiry(cert_file);
                Some(PreparedManualTls {
                    server,
                    quic,
                    expires,
                })
            }
            _ => None,
        };
        let http3_socket = if config.http3.enabled {
            let udp_addr = config.http3.listen.unwrap_or(local_addr);
            match bind_udp_std(udp_addr, true) {
                Ok(socket) => Some(socket),
                Err(err) => {
                    warn!(error = %err, "failed to bind HTTP/3 listener; continuing without it");
                    None
                }
            }
        } else {
            None
        };
        Ok(PreparedProxySockets {
            listener,
            local_addr,
            http3_socket,
            manual_tls,
        })
    }

    /// Construct a running server inside the Tokio runtime from sockets and
    /// manual TLS material already prepared by [`Server::prepare_sync`].
    pub fn from_prepared(
        prepared: PreparedProxySockets,
        config: Arc<Snapshot<CompiledConfig>>,
        metrics: Arc<Metrics>,
        acme: Option<&AcmeService>,
    ) -> Result<Self, Error> {
        let listener = TcpListener::from_std(prepared.listener).map_err(|source| Error::Bind {
            addr: prepared.local_addr.to_string(),
            source,
        })?;
        let snapshot = config.load();
        metrics.observations.configure(&snapshot);
        let connect_timeout = snapshot.timeouts.upstream_connect;
        let (tls, scheme, quic_tls) = match acme {
            Some(service) => (
                TlsMode::Static(tokio_rustls::TlsAcceptor::from(service.tls_config())),
                "https",
                Some(service.quic_config()),
            ),
            None => match prepared.manual_tls {
                Some(manual) => {
                    if let Some(expires) = manual.expires {
                        metrics.observations.certificate(expires);
                    }
                    (
                        TlsMode::Static(tokio_rustls::TlsAcceptor::from(manual.server)),
                        "https",
                        manual.quic,
                    )
                }
                None => (TlsMode::Plain, "http", None),
            },
        };
        let (http3, alt_svc) = match (prepared.http3_socket, quic_tls) {
            (Some(socket), Some(quic_config)) => {
                match http3::from_socket(&snapshot, socket, quic_config) {
                    Ok(h3_listener) => {
                        info!(addr = %h3_listener.local_addr, "HTTP/3 listening");
                        (Some(h3_listener.endpoint), h3_listener.alt_svc)
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            "failed to start HTTP/3 listener; continuing without it"
                        );
                        (None, None)
                    }
                }
            }
            _ => (None, None),
        };
        drop(snapshot);
        if let Some(service) = acme {
            service.activate();
        }
        Ok(Self {
            listener,
            context: Context {
                config,
                client: Arc::new(Snapshot::new(UpstreamClient::new(connect_timeout))),
                protection: Arc::new(ProtectionState::new()),
                metrics,
                maintenance: Arc::new(MaintenanceState::new()),
                admin_access: Arc::new(AdminAccessState::new()),
                inspection: Arc::new(InspectionBudget::new()),
                upload_slots: Arc::new(Semaphore::new(upload_inspection_concurrency())),
                rule_slots: Arc::new(Semaphore::new(rule_evaluation_concurrency())),
                jwt_observer: Arc::new(crate::jwt::JwtOriginObserver::new()),
                tls,
                scheme,
                alt_svc,
            },
            http3,
        })
    }

    pub async fn bind(
        addr: SocketAddr,
        config: Arc<Snapshot<CompiledConfig>>,
        metrics: Arc<Metrics>,
        acme: Option<&AcmeService>,
    ) -> Result<Self, Error> {
        let listener = bind_listener(addr).await?;
        let local_addr = listener.local_addr()?;
        let snapshot = config.load();
        metrics.observations.configure(&snapshot);
        let connect_timeout = snapshot.timeouts.upstream_connect;
        let (tls, scheme) = match acme {
            Some(service) => (
                TlsMode::Static(tokio_rustls::TlsAcceptor::from(service.tls_config())),
                "https",
            ),
            None => match snapshot.tls.as_ref() {
                Some(tls) => {
                    let (Some(cert_file), Some(key_file)) = (&tls.cert_file, &tls.key_file) else {
                        return Err(Error::Tls(
                            "tls.cert_file and tls.key_file are required unless tls.acme is enabled"
                                .to_owned(),
                        ));
                    };
                    let server_config = tls::load_server_config(cert_file, key_file)?;
                    if let Some(expires) = tls::certificate_expiry(cert_file) {
                        metrics.observations.certificate(expires);
                    }
                    (
                        TlsMode::Static(tokio_rustls::TlsAcceptor::from(server_config)),
                        "https",
                    )
                }
                None => (TlsMode::Plain, "http"),
            },
        };
        let (http3, alt_svc) = match http3::bind(&snapshot, local_addr, acme) {
            Ok(Some(listener)) => {
                info!(addr = %listener.local_addr, "HTTP/3 listening");
                (Some(listener.endpoint), listener.alt_svc)
            }
            Ok(None) => (None, None),
            Err(err) => {
                warn!(error = %err, "failed to start HTTP/3 listener; continuing without it");
                (None, None)
            }
        };
        drop(snapshot);
        if let Some(service) = acme {
            service.activate();
        }
        Ok(Self {
            listener,
            context: Context {
                config,
                client: Arc::new(Snapshot::new(UpstreamClient::new(connect_timeout))),
                protection: Arc::new(ProtectionState::new()),
                metrics,
                maintenance: Arc::new(MaintenanceState::new()),
                admin_access: Arc::new(AdminAccessState::new()),
                inspection: Arc::new(InspectionBudget::new()),
                upload_slots: Arc::new(Semaphore::new(upload_inspection_concurrency())),
                rule_slots: Arc::new(Semaphore::new(rule_evaluation_concurrency())),
                jwt_observer: Arc::new(crate::jwt::JwtOriginObserver::new()),
                tls,
                scheme,
                alt_svc,
            },
            http3,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn protection(&self) -> Arc<ProtectionState> {
        Arc::clone(&self.context.protection)
    }

    pub fn maintenance(&self) -> Arc<MaintenanceState> {
        Arc::clone(&self.context.maintenance)
    }

    /// Time-limited open and close overrides for administrative application
    /// functions, shared with the loopback admin listener.
    pub fn admin_access(&self) -> Arc<AdminAccessState> {
        self.context.admin_access_state()
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let Server {
            listener,
            context,
            http3,
        } = self;
        let http3_task = http3.map(|endpoint| {
            let context = context.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(http3::serve(endpoint, context, shutdown))
        });
        let mut connections = JoinSet::new();
        let mut accept_backoff = crate::proxy::AcceptBackoff::new();

        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow_and_update() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            accept_backoff.on_success();
                            let peer = normalize_peer(peer);
                            let context = context.clone();
                            let connection_shutdown = shutdown.clone();
                            let config = context.config();
                            match context.try_acquire_connection(peer.ip()) {
                                Some(guard) => {
                                    let header_read_timeout = config.timeouts.header_read;
                                    connections.spawn(serve_connection(
                                        stream,
                                        peer,
                                        context,
                                        header_read_timeout,
                                        connection_shutdown,
                                        guard,
                                    ));
                                }
                                None => {
                                    warn!(client = %peer.ip(), "connection limit exceeded");
                                    connections.spawn(reject_connection(
                                        stream,
                                        context.tls.rejection_response(),
                                    ));
                                }
                            }
                        }
                        Err(err) => {
                            let (sleep, should_log, suppressed) = accept_backoff.on_error(&err);
                            if should_log {
                                warn!(
                                    error = %err,
                                    suppressed,
                                    "failed to accept connection"
                                );
                            }
                            if let Some(delay) = sleep {
                                tokio::select! {
                                    _ = tokio::time::sleep(delay) => {}
                                    changed = shutdown.changed() => {
                                        if changed.is_err() || *shutdown.borrow_and_update() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(err) = result {
                        debug!(error = %err, "connection task failed");
                    }
                }
            }
        }

        drop(listener);
        let grace = context.config().timeouts.shutdown_grace;
        info!(?grace, "listener stopped, draining connections");
        drain_connections(&mut connections, grace).await;
        if let Some(task) = http3_task {
            let _ = task.await;
        }
    }
}

pub(crate) fn normalize_peer(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(peer.ip()), peer.port())
}

pub(crate) async fn drain_connections(connections: &mut JoinSet<()>, grace: Duration) {
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        match tokio::time::timeout_at(deadline, connections.join_next()).await {
            Ok(Some(Ok(()))) => continue,
            Ok(Some(Err(err))) => {
                debug!(error = %err, "connection task failed");
            }
            Ok(None) => break,
            Err(_) => {
                warn!("shutdown grace elapsed, aborting remaining connections");
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                break;
            }
        }
    }
}

/// A connection-level rejection before any request was parsed. Plaintext
/// listeners get a best-effort `503`; TLS listeners close without writing
/// because they cannot carry HTTP before the handshake. Deliberately not
/// counted in `kunato_requests_total`, which tracks requests Kunato kept and
/// evaluated (or answered) as requests.
async fn reject_connection(mut stream: tokio::net::TcpStream, response: Option<&'static [u8]>) {
    if let Some(response) = response {
        let _ = stream.write_all(response).await;
    }
    let _ = stream.shutdown().await;
}

async fn serve_connection(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    context: Context,
    header_read_timeout: Duration,
    shutdown: watch::Receiver<bool>,
    guard: ConnectionGuard,
) {
    match context.tls.clone() {
        TlsMode::Static(acceptor) => {
            let tls = match tokio::time::timeout(header_read_timeout, acceptor.accept(stream)).await
            {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => {
                    context.metrics.record_tls_handshake_error();
                    debug!(client = %peer, error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    context.metrics.record_tls_handshake_timeout();
                    debug!(client = %peer, "TLS handshake timed out");
                    return;
                }
            };
            let kx_group = context.metrics.record_tls_handshake(
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|group| group.name()),
            );
            debug!(client = %peer, kx_group, "TLS handshake completed");
            serve_tls_connection(tls, peer, context, header_read_timeout, shutdown, guard).await;
        }
        TlsMode::Plain => {
            let Some((protocol, prefix)) = detect_protocol(&mut stream, header_read_timeout).await
            else {
                debug!(client = %peer, "connection ended before HTTP version detection");
                return;
            };
            let write_idle = context.config().timeouts.connection_idle;
            serve_io(
                TokioIo::new(WriteIdleIo::new(
                    PrefixedIo::new(stream, prefix),
                    write_idle,
                )),
                protocol,
                peer,
                context,
                header_read_timeout,
                shutdown,
                guard,
            )
            .await;
        }
    }
}

async fn serve_tls_connection(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer: SocketAddr,
    context: Context,
    header_read_timeout: Duration,
    shutdown: watch::Receiver<bool>,
    guard: ConnectionGuard,
) {
    if tls.get_ref().1.alpn_protocol() == Some(ACME_TLS_ALPN) {
        debug!(client = %peer, "TLS-ALPN-01 challenge completed");
        return;
    }
    let protocol = if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        Protocol::Http2
    } else {
        Protocol::Http1
    };
    let write_idle = context.config().timeouts.connection_idle;
    serve_io(
        TokioIo::new(WriteIdleIo::new(tls, write_idle)),
        protocol,
        peer,
        context,
        header_read_timeout,
        shutdown,
        guard,
    )
    .await;
}

/// Classify a plaintext connection as HTTP/1 or HTTP/2 by reading just enough
/// of the HTTP/2 preface, returning the consumed bytes so they can be replayed
/// to the protocol parser. Reads are bounded by the deadline and never busy-loop
/// on unread data.
async fn detect_protocol(
    stream: &mut tokio::net::TcpStream,
    timeout: Duration,
) -> Option<(Protocol, Vec<u8>)> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(H2_PREFACE.len());

    loop {
        if buf.len() >= H2_PREFACE.len() {
            return Some((Protocol::Http2, buf));
        }
        let mut chunk = [0u8; 32];
        let read = match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(read)) => read,
            Ok(Err(_)) => return None,
        };
        buf.extend_from_slice(&chunk[..read]);
        let seen = &buf[..buf.len().min(H2_PREFACE.len())];
        if !H2_PREFACE.starts_with(seen) {
            return Some((Protocol::Http1, buf));
        }
    }

    if buf.is_empty() {
        None
    } else {
        Some((Protocol::Http1, buf))
    }
}

/// Replays bytes that were consumed during protocol detection before the
/// wrapped stream, then delegates every operation to it.
struct PrefixedIo<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let remaining = &this.prefix[this.offset..];
        if !remaining.is_empty() {
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.offset += take;
            if this.offset == this.prefix.len() {
                this.prefix.clear();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Disconnects a client that stops accepting response bytes. The inspection
/// guard travels with the response body, so a client that reads nothing would
/// otherwise keep its reservation (and its connection slot) forever.
struct WriteIdleIo<I> {
    inner: I,
    idle: Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<I> WriteIdleIo<I> {
    fn new(inner: I, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            deadline: None,
        }
    }

    fn poll_progress<F, T>(
        &mut self,
        cx: &mut TaskContext<'_>,
        mut poll: F,
    ) -> Poll<std::io::Result<T>>
    where
        F: FnMut(&mut I, &mut TaskContext<'_>) -> Poll<std::io::Result<T>>,
    {
        match poll(&mut self.inner, cx) {
            Poll::Ready(result) => {
                self.deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let idle = self.idle;
                let deadline = self
                    .deadline
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                match deadline.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "client made no write progress",
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for WriteIdleIo<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for WriteIdleIo<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.poll_progress(cx, |inner, cx| Pin::new(inner).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.poll_progress(cx, |inner, cx| Pin::new(inner).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn serve_io<I>(
    io: I,
    protocol: Protocol,
    peer: SocketAddr,
    context: Context,
    header_read_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
    guard: ConnectionGuard,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let limits = context.config();
    let max_header_list_size = u32::try_from(limits.limits.max_header_bytes).unwrap_or(u32::MAX);
    let max_headers = limits.limits.max_headers;
    let max_concurrent_streams = limits.limits.max_concurrent_streams;
    let guard_slot = Arc::new(std::sync::Mutex::new(Some(guard)));
    let activity = (protocol == Protocol::Http2).then(|| Arc::new(ConnectionActivity::new()));
    let watchdog_activity = activity.clone();
    let service_shutdown = shutdown.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let context = context.clone();
        let shutdown = service_shutdown.clone();
        let guard_slot = Arc::clone(&guard_slot);
        let activity = activity.clone();
        async move {
            let active = activity.as_ref().map(ConnectionActivity::start);
            handle_request(request, peer, context, shutdown, guard_slot, active).await
        }
    });

    match protocol {
        Protocol::Http1 => {
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .keep_alive(true)
                .timer(TokioTimer::new())
                .max_headers(max_headers)
                .header_read_timeout(header_read_timeout);
            let connection = builder.serve_connection(io, service).with_upgrades();
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(err) = result {
                        debug!(client = %peer, error = %err, "connection closed with error");
                    }
                }
                _ = shutdown.changed() => {
                    connection.as_mut().graceful_shutdown();
                    if let Err(err) = connection.as_mut().await {
                        debug!(client = %peer, error = %err, "connection closed during shutdown");
                    }
                }
            }
        }
        Protocol::Http2 => {
            let Some(watchdog_activity) = watchdog_activity else {
                debug!(client = %peer, "HTTP/2 connection has no activity tracker");
                return;
            };
            let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            builder
                .timer(TokioTimer::new())
                .max_header_list_size(max_header_list_size)
                .max_concurrent_streams(max_concurrent_streams)
                .keep_alive_interval(Some(H2_KEEP_ALIVE_INTERVAL))
                .keep_alive_timeout(H2_KEEP_ALIVE_TIMEOUT);
            let connection = builder.serve_connection(io, service);
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                result = connection.as_mut() => {
                    if let Err(err) = result {
                        debug!(client = %peer, error = %err, "connection closed with error");
                    }
                }
                _ = shutdown.changed() => {
                    connection.as_mut().graceful_shutdown();
                    if let Err(err) = connection.as_mut().await {
                        debug!(client = %peer, error = %err, "connection closed during shutdown");
                    }
                }
                _ = connection_is_idle(
                    watchdog_activity,
                    header_read_timeout,
                    limits.timeouts.connection_idle,
                ) => {
                    debug!(client = %peer, "closing idle HTTP/2 connection");
                    connection.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(1), connection.as_mut()).await;
                }
            }
        }
    }
}

async fn handle_request(
    request: Request<Incoming>,
    peer: SocketAddr,
    context: Context,
    shutdown: watch::Receiver<bool>,
    guard_slot: Arc<std::sync::Mutex<Option<ConnectionGuard>>>,
    active: Option<ActiveRequest>,
) -> Result<Response<ProxyBody>, Infallible> {
    let history = Arc::clone(&context.metrics.observations);
    Ok(crate::observations::observe(history, async move {
        match handle_request_inner(request, peer, context, shutdown, guard_slot, active).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    })
    .await)
}

async fn handle_request_inner(
    mut request: Request<Incoming>,
    peer: SocketAddr,
    context: Context,
    shutdown: watch::Receiver<bool>,
    guard_slot: Arc<std::sync::Mutex<Option<ConnectionGuard>>>,
    active: Option<ActiveRequest>,
) -> Result<Response<ProxyBody>, Infallible> {
    let upgrade = if is_websocket_upgrade(&request) {
        Some(Upgrade {
            on_upgrade: hyper::upgrade::on(&mut request),
            shutdown,
            guard_slot,
        })
    } else {
        None
    };

    let config = context.config();
    let (mut parts, body) = request.into_parts();
    parts
        .extensions
        .insert(crate::decoy::RequestScheme::from_scheme(context.scheme));
    let image_request = error_page::is_image_request(&parts.method, parts.uri.path());
    let accepts_html = error_page::accepts_html(&parts.headers);
    let resolved = resolve_source(&context, peer, &config, &parts);
    let source = resolved
        .as_ref()
        .copied()
        .unwrap_or_else(|_| ClientSource::direct(peer));
    let serve_image = image_request && !stealth_error_page(&context, &config, source);
    let result = if serve_image {
        Ok(error_page::image_response())
    } else if let Err(err) = resolved {
        Err(err)
    } else if let Some(err) = admission_error(&context, source, &parts, &config) {
        Err(err)
    } else if let Some(err) = host_policy_error(&context, &config, &mut parts, source) {
        Err(err)
    } else if let Some(err) = request_head_error(&config, &parts) {
        Err(err)
    } else if let Some(response) = maintenance_response(&context, &parts) {
        Ok(response)
    } else {
        propagate_session_decoy_coupling(&context, &config, source, &parts);
        if let Some(target) = crate::decoy::match_shadow_route(
            &parts,
            &config,
            source,
            &context.protection,
            &context.admin_access,
        ) {
            handle_local_decoy_http(&context, &config, source, &mut parts, body, target).await
        } else if let Some(response) = admin_access_response(&context, &config, source, &parts) {
            Ok(response)
        } else if let Some(target) = crate::decoy::match_mcp_owned(&parts, &config) {
            handle_local_decoy_http(&context, &config, source, &mut parts, body, target).await
        } else if let Some(response) = decoy_head(&context, &config, source, &mut parts) {
            Ok(response)
        } else if let Some(err) = decoy_gravity_error(&context, &config, source, &parts).await {
            Err(err)
        } else if upgrade.is_some()
            && !parts.headers.contains_key(CONTENT_LENGTH)
            && !parts.headers.contains_key(TRANSFER_ENCODING)
        {
            if let Some(inspection) = request_inspection(&context, source, &parts) {
                let payload = RequestPayload {
                    prefix: Bytes::new(),
                    pending: Vec::new(),
                    rest: None,
                    truncated: false,
                };
                process(
                    parts, payload, source, &config, &context, upgrade, inspection,
                )
                .await
            } else {
                context.record_overloaded();
                Err(inspection_capacity_error())
            }
        } else if let Some(inspection) = request_inspection(&context, source, &parts) {
            match read_body(body, &config, source, inspection, &context).await {
                Ok((body, inspection)) => {
                    process(parts, body, source, &config, &context, upgrade, inspection).await
                }
                Err(err) => Err(err),
            }
        } else {
            context.record_overloaded();
            Err(inspection_capacity_error())
        }
    };
    let mut response = match result {
        Ok(response) => response,
        Err(err) => rejected_for(&context, &config, source, &err, accepts_html),
    };
    config.response_headers.apply(response.headers_mut());
    crate::decoy::finalize(&mut response);
    if let Some(alt_svc) = &context.alt_svc {
        response.headers_mut().insert("alt-svc", alt_svc.clone());
    }
    let (parts, body) = response.into_parts();
    let stream_timeout = (!crate::proxy::response::is_event_stream(&parts.headers))
        .then_some(config.timeouts.response_body);
    let body = match active {
        Some(active) => ActivityBody::new(body, active, stream_timeout).boxed(),
        None => body,
    };
    Ok(Response::from_parts(parts, body))
}

pub(crate) fn request_inspection(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
) -> Option<InspectionGuard> {
    let observation = parts.extensions.get::<crate::decoy::Observation>();
    let mut guard = context
        .reserve_request_inspection(source.client_ip)
        .or_else(|| {
            if observation.is_some_and(|observation| observation.reclaimer().release()) {
                context.reserve_request_inspection(source.client_ip)
            } else {
                None
            }
        })?;
    if let Some(observation) = observation {
        guard.attach_decoy(observation.reclaimer());
    }
    Some(guard)
}

pub(crate) fn finish_local_decoy_body(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &mut http::request::Parts,
    body: &[u8],
    target: crate::decoy::LocalBodyTarget,
    close_h1: bool,
) -> Response<ProxyBody> {
    let outcome = crate::decoy::dispatch_local_body(
        target,
        parts,
        body,
        config,
        source,
        &context.metrics,
        &context.protection,
    );
    if let Some(event) = outcome.engagement {
        apply_decoy_coupling(context, config, source, Some(parts), event);
    }
    let mut response = outcome.response;
    drop(parts.extensions.remove::<crate::decoy::Observation>());
    if close_h1
        && matches!(
            parts.version,
            http::Version::HTTP_10 | http::Version::HTTP_11
        )
    {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

async fn handle_local_decoy_http(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &mut http::request::Parts,
    mut body: Incoming,
    target: crate::decoy::LocalBodyTarget,
) -> Result<Response<ProxyBody>, HttpError> {
    let limit = target.max_body_bytes();
    let (bytes, close_h1) = if target.reads_body(&parts.method) {
        let Some(mut guard) = context
            .inspection
            .reserve_for_key(tracking_key(source.client_ip, &config.protection), 0)
        else {
            context.record_overloaded();
            return Err(inspection_capacity_error());
        };
        let deadline = tokio::time::Instant::now() + config.timeouts.body_read;
        let mut buf = Vec::new();
        let mut truncated = false;
        loop {
            match tokio::time::timeout_at(deadline, body.frame()).await {
                Err(_) => {
                    return Err(HttpError::new(
                        StatusCode::REQUEST_TIMEOUT,
                        "request body read timed out",
                    ));
                }
                Ok(None) => break,
                Ok(Some(Err(_))) => {
                    return Err(HttpError::new(
                        StatusCode::BAD_REQUEST,
                        "malformed request body",
                    ));
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        if let Some(err) = charge_body_bytes(context, source, config, data.len()) {
                            return Err(err);
                        }
                        let remaining = limit.saturating_add(1).saturating_sub(buf.len());
                        let take = data.len().min(remaining);
                        if !grow_inspection_to(&mut guard, buf.len().saturating_add(take)) {
                            context.record_overloaded();
                            return Err(inspection_capacity_error());
                        }
                        buf.extend_from_slice(&data[..take]);
                        if buf.len() > limit {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
        }
        (Bytes::from(buf), truncated)
    } else {
        let has_unread = parts.headers.contains_key(TRANSFER_ENCODING)
            || parts
                .headers
                .get(CONTENT_LENGTH)
                .is_some_and(|length| length.as_bytes() != b"0");
        (Bytes::new(), has_unread)
    };
    Ok(finish_local_decoy_body(
        context, config, source, parts, &bytes, target, close_h1,
    ))
}

pub(crate) fn decoy_head(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &mut http::request::Parts,
) -> Option<Response<ProxyBody>> {
    let inspection = if crate::decoy::active(config)
        && config.decoys.site(&parts.headers).is_some()
        && !crate::decoy::exempt(source.client_ip, &config.protection)
    {
        context.inspection.reserve_for_key(
            tracking_key(source.client_ip, &config.protection),
            crate::decoy::SCAN_BYTES,
        )
    } else {
        None
    };
    let Some(outcome) = crate::decoy::dispatch(
        parts,
        config,
        source,
        Arc::clone(&context.metrics),
        Arc::clone(&context.protection),
        inspection,
    ) else {
        // Release the synchronous 32 KiB head-scan scratch reservation before
        // `read_body` starts so stalled bodies on non-owned decoy-site paths
        // do not pin process-wide inspection budget prior to receiving bytes.
        if let Some(obs) = parts.extensions.get::<crate::decoy::Observation>() {
            obs.release_pre_body_reservation();
        }
        // Proposal 6a: when a verified decoy token/JWT is replayed inside a
        // CORS-immune authentication header on a real origin route (e.g., by
        // a sibling worker on a rotated IP), escalate that source into Tier-2
        // coupling immediately while keeping passive occurrence accounting intact.
        if let Some(site_index) = parts
            .extensions
            .get::<crate::decoy::Observation>()
            .and_then(|obs| obs.origin_auth_engagement())
        {
            apply_decoy_coupling(
                context,
                config,
                source,
                Some(parts),
                crate::decoy::EngagementEvent {
                    signal: crate::decoy::EngagementSignal::OriginCredentialReuse,
                    site_index,
                },
            );
        }
        return None;
    };
    if let Some(event) = outcome.engagement {
        apply_decoy_coupling(context, config, source, Some(parts), event);
    }
    let mut response = outcome.response;
    drop(parts.extensions.remove::<crate::decoy::Observation>());
    if matches!(
        parts.version,
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) && (parts.headers.contains_key(TRANSFER_ENCODING)
        || parts
            .headers
            .get(CONTENT_LENGTH)
            .is_some_and(|length| length.as_bytes() != b"0"))
    {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Some(response)
}

fn apply_decoy_coupling(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: Option<&http::request::Parts>,
    event: crate::decoy::EngagementEvent,
) {
    let coupling = &config.decoys.coupling;
    if !coupling.enabled
        || !config.protection.enabled
        || crate::decoy::exempt(source.client_ip, &config.protection)
    {
        return;
    }
    let site = &config.decoys.sites[event.site_index];
    let cors_immune = event.signal.is_cors_immune();
    if cors_immune {
        if let Some(parts) = parts {
            taint_session_from_parts(context, source, parts, config, true);
        } else {
            taint_recent_sessions_for_ip(context, source, config, true);
        }
    }
    let update = context.protection.record_decoy_engagement(
        source.client_ip,
        &config.protection,
        coupling,
        cors_immune,
    );
    if update.newly_engaged {
        crate::decoy::metrics::bump(
            &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_ENGAGED],
        );
        info!(
            site = %site.name,
            signal = event.signal.as_str(),
            client = %source.client_ip,
            peer = %source.peer,
            ttl_seconds = coupling.engagement_ttl.as_secs(),
            "decoy active engagement started"
        );
    }
    if update.record_sequence {
        let outcome = context.protection.observe_decoy_sequence(
            source.client_ip,
            &config.protection,
            coupling.sequence.weight,
        );
        if outcome.recorded {
            context
                .metrics
                .behavior_sequence_events
                .fetch_add(1, Ordering::Relaxed);
            crate::decoy::metrics::bump(
                &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_SEQUENCE_SCORED],
            );
        }
        if let Some(flag) = outcome.flag {
            record_sequence_flag(context, source, config, parts, "/__decoy/engagement", flag);
        }
    }
    if coupling.lock_admin_access.enabled && config.admin_access.enabled && cors_immune {
        let scope = coupling.lock_admin_access.scope;
        let ttl = coupling.lock_admin_access.ttl;
        if config.mode().is_blocking() {
            let key = match scope {
                crate::decoy::config::AdminLockScope::Source => {
                    Some(tracking_key(source.client_ip, &config.protection))
                }
                crate::decoy::config::AdminLockScope::Global => None,
            };
            let newly_armed =
                context
                    .admin_access
                    .set_decoy_lock(key, ttl, std::time::Instant::now());
            if newly_armed {
                crate::decoy::metrics::bump(
                    &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_ADMIN_LOCKED],
                );
                context
                    .metrics
                    .observations
                    .record_decoy_admin_lock(source.client_ip);
            }
            if newly_armed || update.log_admin_lock {
                warn!(
                    site = %site.name,
                    signal = event.signal.as_str(),
                    scope = scope.as_str(),
                    ttl_seconds = ttl.as_secs(),
                    enforced = true,
                    client = %source.client_ip,
                    peer = %source.peer,
                    "decoy admin access lockdown active"
                );
            }
        } else if update.log_admin_lock {
            crate::decoy::metrics::bump(
                &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_ADMIN_DETECTED],
            );
            warn!(
                site = %site.name,
                signal = event.signal.as_str(),
                scope = scope.as_str(),
                ttl_seconds = ttl.as_secs(),
                enforced = false,
                client = %source.client_ip,
                peer = %source.peer,
                "decoy admin access lockdown detected"
            );
        }
    }
}

/// Apply origin-only Asymmetric Gravity throttling (and optional bounded
/// stealth tarpit sleep) to sources currently engaged in decoys. Called
/// strictly after `decoy_head()` returns `None` so decoy-owned routes stay
/// fast while real-origin probing is slowed or rejected with `429`.
pub(crate) async fn decoy_gravity_error(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
) -> Option<HttpError> {
    if !crate::decoy::active(config)
        || !config.decoys.coupling.enabled
        || !config.decoys.coupling.gravity.enabled
        || crate::decoy::is_ghost_decoy_candidate(parts, config)
    {
        return None;
    }
    let upgrade = parts.headers.contains_key("upgrade");
    match context.protection.check_decoy_gravity(
        source.client_ip,
        &parts.method,
        parts.uri.path(),
        upgrade,
        &config.protection,
        &config.decoys.coupling,
    ) {
        GravityDecision::Allow => None,
        GravityDecision::TarpitAllow {
            delay,
            guard,
            limit_rps,
            grace_used,
        } => {
            let _guard = guard;
            tokio::time::sleep(delay).await;
            info!(
                event = "decoy.gravity_tarpit",
                client = %source.client_ip,
                peer = %source.peer,
                delay_ms = duration_millis(delay),
                grace_used,
                limit_rps,
                enforced = true,
                method = parts.method.as_str(),
                path = %crate::decoy::log_path(parts.uri.path()),
                "decoy gravity stealth tarpit absorbed over-budget request"
            );
            None
        }
        GravityDecision::Throttled {
            retry_after,
            limit_rps,
            log,
            tarpit,
        } => {
            if let Some((delay, guard)) = tarpit {
                let _guard = guard;
                tokio::time::sleep(delay).await;
            }
            crate::decoy::metrics::bump(
                &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_GRAVITY_THROTTLED],
            );
            context
                .metrics
                .observations
                .record_decoy_gravity(source.client_ip);
            crate::observations::reject(crate::console::model::RejectionReason::RateLimit);
            if let Some(report) = log {
                info!(
                    event = "decoy.gravity",
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    retry_after_ms = duration_millis(retry_after),
                    suppressed = report.suppressed,
                    limit_rps,
                    enforced = true,
                    method = parts.method.as_str(),
                    path = %crate::decoy::log_path(parts.uri.path()),
                    "decoy gravity rate limit exceeded"
                );
            }
            Some(HttpError::with_retry_after(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded",
                retry_after,
            ))
        }
        GravityDecision::Detected {
            retry_after,
            limit_rps,
            log,
        } => {
            crate::decoy::metrics::bump(
                &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_GRAVITY_DETECTED],
            );
            if let Some(report) = log {
                info!(
                    event = "decoy.gravity",
                    client = %source.client_ip,
                    peer = %source.peer,
                    status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                    retry_after_ms = duration_millis(retry_after),
                    suppressed = report.suppressed,
                    limit_rps,
                    enforced = false,
                    method = parts.method.as_str(),
                    path = %crate::decoy::log_path(parts.uri.path()),
                    "decoy gravity rate limit exceeded"
                );
            }
            None
        }
    }
}

pub(crate) fn resolve_source(
    context: &Context,
    peer: SocketAddr,
    config: &CompiledConfig,
    parts: &http::request::Parts,
) -> Result<ClientSource, HttpError> {
    context.metrics.requests.fetch_add(1, Ordering::Relaxed);
    crate::observations::request_head(config, parts);
    let result = config
        .client_ip
        .resolve(peer, &parts.headers)
        .map_err(|reason| {
            HttpError::new(StatusCode::BAD_REQUEST, reason)
                .with_reason(crate::console::model::RejectionReason::ClientIdentity)
        });
    crate::observations::identity(
        result
            .as_ref()
            .copied()
            .unwrap_or_else(|_| ClientSource::direct(peer)),
    );
    crate::observations::country(
        result
            .as_ref()
            .ok()
            .and_then(|source| config.geoip.lookup(source.client_ip)),
    );
    result
}

/// Admission check that runs before a request body is ingested. It consumes
/// the source's rate budget, so a rate-limited client
/// never causes a body buffer allocation.
pub(crate) fn admission_error(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
    config: &CompiledConfig,
) -> Option<HttpError> {
    if let Some(policy) = &config.country_policy {
        let country = config.geoip.lookup(source.client_ip);
        match policy.check(source.client_ip, country) {
            CountryPolicyDecision::Continue => {}
            CountryPolicyDecision::Log => {
                info!(
                    client = %source.client_ip,
                    country = %country.map(|country| country.to_string()).unwrap_or_else(|| "unknown".to_owned()),
                    path = %crate::decoy::log_path(parts.uri.path()),
                    "country policy would reject this client"
                );
            }
            CountryPolicyDecision::Reject => {
                return Some(
                    HttpError::new(StatusCode::FORBIDDEN, "Forbidden")
                        .with_reason(crate::console::model::RejectionReason::CountryPolicy),
                );
            }
        }
    }
    if let Some(remaining) =
        context
            .protection
            .global_auth_block(source.client_ip, parts.uri.path(), &config.protection)
    {
        context
            .metrics
            .behavior_blocked
            .fetch_add(1, Ordering::Relaxed);
        crate::observations::reject(crate::console::model::RejectionReason::Behavior);
        warn!(
            client = %source.client_ip, peer = %source.peer,
            path = %crate::decoy::log_path(parts.uri.path()),
            remaining_secs = remaining.as_secs(),
            "global authentication abuse mitigation active"
        );
        return Some(HttpError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "authentication abuse mitigation active",
        ));
    }
    let decision = context
        .protection
        .check_request(source.client_ip, &config.protection);
    protection_error(
        context,
        source,
        config,
        Some((parts.method.as_str(), parts.uri.path())),
        decision,
    )
}

/// Enforce the optional Host/authority allowlist before the request body is
/// ingested. The helper also promotes `:authority` to `Host`, so callers get a
/// normalized request head for rule evaluation and forwarding.
pub(crate) fn host_policy_error(
    context: &Context,
    config: &CompiledConfig,
    parts: &mut http::request::Parts,
    source: ClientSource,
) -> Option<HttpError> {
    forward::normalize_host_header(parts);
    let allowed = config.allowed_hosts.as_ref()?;
    let Err(violation) = allowed.check(parts) else {
        return None;
    };
    context
        .metrics
        .host_rejected
        .fetch_add(1, Ordering::Relaxed);
    crate::observations::reject(crate::console::model::RejectionReason::Host);
    if let Some(host) = violation.host() {
        debug!(
            client = %source.client_ip, peer = %source.peer,
            host = %host,
            "request Host is not in allowed_hosts"
        );
    }
    Some(HttpError::new(violation.status(), violation.message()))
}

/// Serve the maintenance page instead of the origin while maintenance mode is
/// on. Request bodies are never read in this mode; the artwork path is the
/// only request that receives something other than the page.
pub(crate) fn maintenance_response(
    context: &Context,
    parts: &http::request::Parts,
) -> Option<Response<ProxyBody>> {
    context
        .maintenance
        .enabled()
        .then(|| crate::maintenance::response(parts.uri.path()))
}

/// Apply the configured default state and any active open/close overrides to
/// requests that match a declared administrative function. A denied request
/// looks like any missing path, so a discovered administrative URL is not a
/// usable entry point while the gate is closed. An allowed request returns
/// `None` and continues through the normal body inspection, rule evaluation,
/// and forwarding path.
pub(crate) fn admin_access_response(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
) -> Option<Response<ProxyBody>> {
    if !config.admin_access.enabled {
        return None;
    }
    let forms = crate::request_view::path_forms(parts.uri.path());
    let decoy_lock = (crate::decoy::active(config)
        && config.decoys.coupling.enabled
        && config.decoys.coupling.lock_admin_access.enabled
        && config.mode().is_blocking()
        && !crate::decoy::exempt(source.client_ip, &config.protection))
    .then(|| match config.decoys.coupling.lock_admin_access.scope {
        crate::decoy::config::AdminLockScope::Global => crate::admin_access::DecoyLockCheck::Global,
        crate::decoy::config::AdminLockScope::Source => {
            crate::admin_access::DecoyLockCheck::Source(tracking_key(
                source.client_ip,
                &config.protection,
            ))
        }
    });
    let decision = config.admin_access.decide_with_decoy(
        &context.admin_access,
        normalize_ip(source.client_ip),
        decoy_lock,
        &forms,
        std::time::Instant::now(),
    );
    match decision {
        AdminAccessDecision::NotGated => None,
        AdminAccessDecision::Allowed(function) => {
            context
                .metrics
                .admin_access_allowed
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                client = %source.client_ip, peer = %source.peer,
                method = %parts.method,
                path = %crate::decoy::log_path(parts.uri.path()),
                function = %function,
                "administrative access open"
            );
            None
        }
        AdminAccessDecision::Denied(function) | AdminAccessDecision::DeniedByDecoy(function) => {
            let decoy_locked = matches!(decision, AdminAccessDecision::DeniedByDecoy(_));
            crate::observations::reject(crate::console::model::RejectionReason::AdminAccess);
            context
                .metrics
                .admin_access_denied
                .fetch_add(1, Ordering::Relaxed);
            info!(
                client = %source.client_ip, peer = %source.peer,
                method = %parts.method,
                path = %crate::decoy::log_path(parts.uri.path()),
                function = %function,
                decoy_lock = decoy_locked,
                "administrative access denied; the effective state is closed"
            );
            record_sequence(
                context,
                source,
                config,
                SequenceKind::AdminGate,
                parts.uri.path(),
                Some(function),
            );
            let stealth = stealth_error_page(context, config, source);
            let mut response = if error_page::accepts_html(&parts.headers) {
                error_page::page_for(StatusCode::NOT_FOUND, stealth).expect("admin 404 page")
            } else {
                forward::error_response(StatusCode::NOT_FOUND, "not found")
            };
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Some(response)
        }
    }
}

/// Reject a request whose absolute-form authority and `Host` header disagree.
/// Forwarding would use the URI path with the Host header, so an inspection
/// that saw one host could hand the origin a different virtual host.
fn authority_mismatch_error(parts: &http::request::Parts) -> Option<HttpError> {
    let authority = parts.uri.authority()?;
    let host = parts.headers.get(HOST)?;
    let Ok(host) = host.to_str() else {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "malformed Host header",
        ));
    };
    if authority_agrees(authority, host) {
        return None;
    }
    Some(HttpError::new(
        StatusCode::BAD_REQUEST,
        "Host header does not match request authority",
    ))
}

fn authority_agrees(authority: &http::uri::Authority, host: &str) -> bool {
    let host = host.trim();
    let (host_name, host_port) = split_host_port(host);
    if !host_name.eq_ignore_ascii_case(authority.host()) {
        return false;
    }
    match (authority.port_u16(), host_port) {
        (Some(authority_port), Some(host_port)) => authority_port == host_port,
        (Some(_), None) => false,
        (None, Some(host_port)) => host_port == 80 || host_port == 443,
        (None, None) => true,
    }
}

fn split_host_port(host: &str) -> (&str, Option<u16>) {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((name, suffix)) = rest.split_once(']') {
            let port = suffix
                .strip_prefix(':')
                .and_then(|port| port.parse::<u16>().ok());
            return (name, port);
        }
        return (host, None);
    }
    if let Some((name, port)) = host.rsplit_once(':')
        && !name.contains(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return (name, Some(port));
    }
    (host, None)
}

/// `Connection` names hop-by-hop fields that a proxy removes before
/// forwarding. Removing a field after rule evaluation would let the origin see
/// a different request than the one Kunato inspected, so a client may only
/// name standard hop-by-hop fields here. Naming any end-to-end field that is
/// present (or a security-sensitive field) is rejected.
fn connection_header_error(headers: &HeaderMap) -> Option<HttpError> {
    const SENSITIVE: &[&str] = &[
        "authorization",
        "content-encoding",
        "content-length",
        "content-type",
        "cookie",
        "host",
        "origin",
        "referer",
        "user-agent",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ];
    for value in headers.get_all(CONNECTION) {
        let Ok(value) = value.to_str() else {
            return Some(HttpError::new(
                StatusCode::BAD_REQUEST,
                "malformed Connection header",
            ));
        };
        for token in value.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let Ok(name) = http::header::HeaderName::from_bytes(token.as_bytes()) else {
                return Some(HttpError::new(
                    StatusCode::BAD_REQUEST,
                    "malformed Connection header",
                ));
            };
            if name.as_str() == "close" || forward::is_hop_by_hop(&name) {
                continue;
            }
            if SENSITIVE.contains(&name.as_str()) || headers.contains_key(&name) {
                return Some(HttpError::new(
                    StatusCode::BAD_REQUEST,
                    "Connection header names an end-to-end field",
                ));
            }
        }
    }
    None
}

pub(crate) fn parse_content_length_value(value: &http::HeaderValue) -> Option<u64> {
    let text = value.to_str().ok()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

pub(crate) fn parsed_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(parse_content_length_value)
}

/// Reject invalid request heads before allocating or reading a body.
pub(crate) fn request_head_error(
    config: &CompiledConfig,
    parts: &http::request::Parts,
) -> Option<HttpError> {
    if non_canonical_method(&parts.method) {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "non-canonical HTTP method",
        ));
    }
    // A method is a short token, but HTTP/2 and HTTP/3 carry it as a
    // pseudo-header the origin has to re-materialize. Origins that size a
    // buffer from it, or that re-parse it as part of the request line, break
    // on lengths no real method reaches: mod_http2 before 2.4.72
    // dereferenced a NULL pointer when `:method` was longer than
    // `LimitRequestLine` (CVE-2026-138782). Bound it before forwarding.
    if parts.method.as_str().len() > MAX_METHOD_BYTES {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "HTTP method is too long",
        ));
    }
    // A reverse proxy does not implement tunnels. Forwarding CONNECT (and its
    // declared content) would let a non-consuming origin parse the bytes as a
    // second request, so refuse the method before any body is read.
    if parts.method == http::Method::CONNECT {
        return Some(HttpError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "CONNECT is not supported",
        ));
    }
    // Reject a request target that carries no absolute path. The `http` crate
    // parses an authority-form target (`host:port`, which RFC 9112 permits only
    // for CONNECT, already refused) and an HTTP/3 header block without
    // `:path`/`:scheme` into a URI with an empty path. `forward_request`
    // substitutes `/` for the missing target, so the origin would serve a path
    // that no path condition ever saw, while the rule engine, the admin gate and
    // the decoy router all evaluate the empty form.
    let path = parts.uri.path();
    if path.is_empty() {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "request target has no path",
        ));
    }
    if path == "*" {
        // Asterisk-form is defined only for OPTIONS (RFC 9112 section 3.2.4).
        if parts.method != http::Method::OPTIONS {
            return Some(HttpError::new(
                StatusCode::BAD_REQUEST,
                "asterisk-form request target requires OPTIONS",
            ));
        }
    } else if !path.starts_with('/') {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "unsupported request-target form",
        ));
    }

    if let Some(err) = authority_mismatch_error(parts) {
        return Some(err);
    }
    // RFC 9112 requires HTTP/1.1 clients to send one Host field, and the
    // upstream client would otherwise synthesize one from the configured
    // upstream authority after rule evaluation. Rejecting the request keeps
    // every Host-conditioned rule, the forwarded Host, and the origin's
    // virtual-host selection looking at the same value. An absolute-form
    // target carries the authority in the request URI, and HTTP/2/HTTP/3
    // `:authority` is promoted by `normalize_host_header` before this check.
    if !parts.headers.contains_key(HOST) && parts.uri.authority().is_none() {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "missing Host header",
        ));
    }
    if let Some(err) = connection_header_error(&parts.headers) {
        return Some(err);
    }

    // PHP rewrites `.` to `_` when it maps a request header into `$_SERVER`, so
    // `X.Authenticated.User` and `X-Authenticated-User` reach the application as
    // the same `HTTP_X_AUTHENTICATED_USER` key. Forwarding one spelling while
    // stripping or inspecting the other lets the origin read a value that
    // neither the rule engine nor the proxy rewrite saw; that aliasing is the
    // FrankenPHP authentication bypass (CVE-2026-128023). Dotted header names
    // are otherwise vanishingly rare, so refuse the request instead of guessing
    // which spelling the origin means.
    if parts.headers.keys().any(|name| name.as_str().contains('.')) {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "ambiguous request header name",
        ));
    }
    // The same CGI/PHP aliasing applies to `_`: a client can supply
    // `Remote_User` or `X_Forwarded_For` to reach an origin as the hyphenated
    // identity or proxy header that the proxy did not strip (GoDoxy
    // CVE-2026-152637). Reject underscore spellings of trusted headers while
    // leaving ordinary underscore headers alone.
    if parts
        .headers
        .keys()
        .any(|name| forward::is_ambiguous_trusted_header_alias(name.as_str()))
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "ambiguous request header name",
        ));
    }
    if parts.headers.get_all(HOST).iter().count() > 1 {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "duplicate Host header",
        ));
    }
    // RFC 9110 removed userinfo from the Host field, and RFC 9114 forbids it
    // in `:authority` for http and https. The `http` crate keeps userinfo in
    // the authority string while `host()` strips it, so `trusted.test@evil.test`
    // is two different hosts depending on the reader: the allowlist, the rule
    // engine, and `X-Forwarded-Host` see one value while an origin that builds
    // a URL from the raw authority, or that converts between `:authority` and
    // `Host`, sees the other (Netty CVE-2026-147430 and CVE-2026-147431).
    // Rejecting it keeps every reader on the same origin.
    if parts
        .headers
        .get(HOST)
        .is_some_and(|host| host.as_bytes().contains(&b'@'))
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "Host header carries userinfo",
        ));
    }
    if parts
        .uri
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "request authority carries userinfo",
        ));
    }
    if parts.headers.get_all(CONTENT_LENGTH).iter().count() > 1 {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "duplicate Content-Length header",
        ));
    }
    if let Some(value) = parts.headers.get(CONTENT_LENGTH)
        && parse_content_length_value(value).is_none()
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "malformed Content-Length header",
        ));
    }
    // RFC 9110 defines Content-Type as a single field. Downstream parsers pick
    // the first or the last header, so a duplicate pair can hide a JSON or
    // script body from inspection while the origin decodes it.
    if parts.headers.get_all(CONTENT_TYPE).iter().count() > 1 {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "duplicate Content-Type header",
        ));
    }
    if let Some(content_type) = parts.headers.get(CONTENT_TYPE) {
        let Ok(value) = content_type.to_str() else {
            return Some(HttpError::new(
                StatusCode::BAD_REQUEST,
                "malformed Content-Type header",
            ));
        };
        let media = value.split(';').next().unwrap_or_default().trim();
        if media.to_ascii_lowercase().starts_with("multipart/")
            && !crate::decoding::multipart_boundaries(value)
                .is_ok_and(|boundaries| !boundaries.is_empty())
        {
            // The origin may still read a boundary this parser cannot, so accepting
            // the declaration would let it split the body differently from the
            // inspection.
            return Some(HttpError::new(
                StatusCode::BAD_REQUEST,
                "malformed multipart boundary",
            ));
        }
    }
    if parts.headers.contains_key(CONTENT_LENGTH) && parts.headers.contains_key(TRANSFER_ENCODING) {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "ambiguous request framing",
        ));
    }
    // Kunato frames the request itself, so a `100-continue` expectation is
    // already satisfied and forwarding it would make the origin answer an
    // interim response the client is not waiting for. Origin parsers get this
    // wrong: Netty's aggregator rejected the request and then left the
    // declared body unread in the decoder's buffer, which the next request on
    // the connection could absorb (CVE-2026-147420). Only the one expectation
    // HTTP/1.1 defines is accepted, and `forward_request` drops it.
    let mut expectations = parts.headers.get_all(EXPECT).iter();
    if let Some(expectation) = expectations.next()
        && (!expectation
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("100-continue"))
            || expectations.next().is_some())
    {
        return Some(HttpError::new(
            StatusCode::EXPECTATION_FAILED,
            "unsupported Expect header",
        ));
    }
    if let Some(encoding) = parts.headers.get(TRANSFER_ENCODING)
        && !encoding.as_bytes().eq_ignore_ascii_case(b"chunked")
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "unsupported Transfer-Encoding",
        ));
    }
    // A safe method with a declared body is a smuggling and cache-poisoning
    // shape. Reject the framing before waiting for a chunked body that a
    // conforming client never sends.
    if matches!(parts.method, http::Method::GET | http::Method::HEAD)
        && parts.headers.contains_key(TRANSFER_ENCODING)
    {
        return Some(HttpError::new(
            StatusCode::BAD_REQUEST,
            "request body on a safe method",
        ));
    }

    let request_target = parts
        .uri
        .path_and_query()
        .map_or(0, |target| target.as_str().len());
    if request_target > config.limits.max_path_bytes {
        return Some(HttpError::new(StatusCode::URI_TOO_LONG, "URI too long"));
    }

    let header_bytes: usize = parts
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
        .sum();
    if parts.headers.len() > config.limits.max_headers
        || header_bytes > config.limits.max_header_bytes
    {
        return Some(HttpError::new(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers too large",
        ));
    }
    None
}

/// Stable error for requests that could not reserve inspection memory. The
/// client should retry after the current inspections release their budget.
pub(crate) fn inspection_capacity_error() -> HttpError {
    crate::observations::reject(crate::console::model::RejectionReason::Overload);
    HttpError::with_retry_after(
        StatusCode::SERVICE_UNAVAILABLE,
        "inspection capacity exhausted",
        Duration::from_secs(1),
    )
}

/// Map a protection decision to the error response Kunato returns, recording
/// the matching metric. `Decision::Allow` maps to `None`.
///
/// Rate-limit and ban decisions also produce an aggregated `info`/`warn` line
/// per source. Individual rejections stay at debug level to avoid turning a
/// flood into a journal-write amplifier.
pub(crate) fn protection_error(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    request: Option<(&str, &str)>,
    decision: Decision,
) -> Option<HttpError> {
    if let Some(report) =
        context
            .protection
            .record_throttle(source.client_ip, &config.protection, decision)
    {
        let (method, path) = request.unzip();
        let (event, message, retry_after) = match decision {
            Decision::RateLimited { retry_after } => {
                ("protection.rate_limit", "rate limit exceeded", retry_after)
            }
            Decision::Banned { retry_after } => {
                ("protection.ban", "client temporarily banned", retry_after)
            }
            _ => {
                return protection_http_error(context, source, config, decision);
            }
        };
        if event == "protection.ban" {
            warn!(
                event = event,
                client = %source.client_ip,
                peer = %source.peer,
                status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                retry_after_ms = duration_millis(retry_after),
                suppressed = report.suppressed,
                method = method.unwrap_or("-"),
                path = %crate::decoy::log_path(path.unwrap_or("-")),
                "{}",
                message
            );
        } else {
            info!(
                event = event,
                client = %source.client_ip,
                peer = %source.peer,
                status = StatusCode::TOO_MANY_REQUESTS.as_u16(),
                retry_after_ms = duration_millis(retry_after),
                suppressed = report.suppressed,
                limit_rps = config.protection.requests_per_second,
                method = method.unwrap_or("-"),
                path = %crate::decoy::log_path(path.unwrap_or("-")),
                "{}",
                message
            );
        }
    }
    if matches!(decision, Decision::Banned { .. }) {
        let path = request.map(|(_, path)| path).unwrap_or("-");
        record_sequence(
            context,
            source,
            config,
            SequenceKind::RateLimitBan,
            path,
            None,
        );
    }
    protection_http_error(context, source, config, decision)
}

fn protection_http_error(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    decision: Decision,
) -> Option<HttpError> {
    match decision {
        Decision::Allow => None,
        Decision::RateLimited { retry_after } => {
            crate::observations::reject(crate::console::model::RejectionReason::RateLimit);
            context.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            Some(HttpError::with_retry_after(
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded",
                retry_after,
            ))
        }
        Decision::Banned { retry_after } => {
            crate::observations::reject(crate::console::model::RejectionReason::Ban);
            context.metrics.banned.fetch_add(1, Ordering::Relaxed);
            let wire_retry_after = context.protection.wire_ban_retry_after(
                source.client_ip,
                &config.protection,
                retry_after,
            );
            Some(HttpError::with_retry_after(
                StatusCode::TOO_MANY_REQUESTS,
                "client temporarily banned",
                wire_retry_after,
            ))
        }
        Decision::Overloaded { retry_after } => {
            crate::observations::reject(crate::console::model::RejectionReason::Overload);
            context.metrics.overloaded.fetch_add(1, Ordering::Relaxed);
            Some(HttpError::with_retry_after(
                StatusCode::SERVICE_UNAVAILABLE,
                "server overloaded",
                retry_after,
            ))
        }
    }
}

/// Charge a source for body bytes as they arrive. This is the same budget the
/// completed-body inspection used to consume, moved to the read loop so a slow
/// or stalled body cannot reserve memory for free.
pub(crate) fn charge_body_bytes(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    bytes: usize,
) -> Option<HttpError> {
    if bytes == 0 {
        return None;
    }
    let decision =
        context
            .protection
            .charge_inspection(source.client_ip, &config.protection, bytes);
    protection_error(context, source, config, None, decision)
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// A request body read for inspection: a bounded prefix plus, when the body is
/// larger, the untaken remainder stream that is forwarded after evaluation.
pub(crate) struct RequestPayload {
    pub(crate) prefix: Bytes,
    pub(crate) pending: Vec<Frame<Bytes>>,
    pub(crate) rest: Option<ProxyBody>,
    pub(crate) truncated: bool,
}

async fn read_body(
    mut body: Incoming,
    config: &CompiledConfig,
    source: ClientSource,
    mut inspection: InspectionGuard,
    context: &Context,
) -> Result<(RequestPayload, InspectionGuard), HttpError> {
    let limit = config.limits.max_body_bytes;
    let deadline = tokio::time::Instant::now() + config.timeouts.body_read;
    let mut prefix: Vec<u8> = Vec::new();
    let mut pending: Vec<Frame<Bytes>> = Vec::new();
    let mut overflowed = false;
    let mut hit_limit = false;

    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => {
                return Err(HttpError::new(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                ));
            }
            Ok(None) => break,
            Ok(Some(Err(_))) => {
                return Err(HttpError::new(
                    StatusCode::BAD_REQUEST,
                    "malformed request body",
                ));
            }
            Ok(Some(Ok(frame))) => frame,
        };

        // Trailer fields are not inspected and are not forwarded: they would
        // otherwise reach the origin over HTTP/2 or HTTP/3 without header
        // limits or rule evaluation.
        if let Ok(data) = frame.into_data() {
            // Charge body bytes as they arrive. Waiting until the body is
            // complete lets a source hold a large inspection buffer while
            // staying under the request rate limit.
            if let Some(err) = charge_body_bytes(context, source, config, data.len()) {
                return Err(err);
            }
            let observed = prefix.len().saturating_add(data.len());
            if !grow_request_inspection_raw(&mut inspection, config, observed) {
                context.record_overloaded();
                return Err(inspection_capacity_error());
            }
            let room = limit.saturating_sub(prefix.len());
            if data.len() >= room {
                let take = room.min(data.len());
                prefix.extend_from_slice(&data[..take]);
                let remainder = data.slice(take..);
                if !remainder.is_empty() {
                    pending.push(Frame::data(remainder));
                    overflowed = true;
                }
                hit_limit = true;
                break;
            }
            prefix.extend_from_slice(&data);
        }
    }

    let mut truncated = overflowed;
    if hit_limit && !truncated {
        truncated = match body.size_hint().exact() {
            // An exact remaining size settles the boundary without reading on.
            Some(remaining) => remaining > 0,
            // Chunked and HTTP/2 bodies report no exact size, so a body that
            // ends exactly at the limit needs a one-frame look-ahead to avoid
            // being mislabeled as truncated.
            None => settle_body_end(&mut body, Some(deadline), &mut pending).await,
        };
    }
    let payload = RequestPayload {
        prefix: Bytes::from(prefix),
        pending,
        rest: if hit_limit {
            Some(body.map_err(|err| Box::new(err) as BoxError).boxed())
        } else {
            None
        },
        truncated,
    };
    Ok((payload, inspection))
}

fn graphql_error(violation: crate::graphql::Violation) -> HttpError {
    crate::observations::reject(crate::console::model::RejectionReason::Graphql);
    match violation {
        crate::graphql::Violation::Incomplete => HttpError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "graphql request body too large to inspect",
        ),
        crate::graphql::Violation::Introspection => {
            HttpError::new(StatusCode::FORBIDDEN, "graphql introspection is disabled")
        }
        crate::graphql::Violation::TooDeep { .. }
        | crate::graphql::Violation::TooManyFields { .. }
        | crate::graphql::Violation::TooComplex => {
            HttpError::new(StatusCode::BAD_REQUEST, "graphql query too complex")
        }
        crate::graphql::Violation::Uninspectable
        | crate::graphql::Violation::Cyclic
        | crate::graphql::Violation::Ambiguous => {
            HttpError::new(StatusCode::BAD_REQUEST, "graphql request rejected")
        }
    }
}

/// Return whether error pages and `/__kunato/error.png` should use stealth
/// mode for `source` (global `error_page.mode: stealth`, or automatic stealth
/// for decoy-engaged / banned sources when `stealth_for_engaged: true`).
pub(crate) fn stealth_error_page(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
) -> bool {
    if config.error_page.mode == crate::config::ErrorPageMode::Stealth {
        return true;
    }
    config.error_page.stealth_for_engaged
        && context.protection.is_engaged_or_banned(
            source.client_ip,
            &config.protection,
            &config.decoys.coupling,
        )
}

pub(crate) fn rejected_for(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    err: &HttpError,
    accepts_html: bool,
) -> Response<ProxyBody> {
    let stealth = stealth_error_page(context, config, source);
    rejected_inner(source, err, accepts_html, stealth)
}

fn rejected_inner(
    source: ClientSource,
    err: &HttpError,
    accepts_html: bool,
    stealth: bool,
) -> Response<ProxyBody> {
    if let Some(reason) = err.rejection_reason {
        crate::observations::reject(reason);
    }
    // Rate limits and load shedding are expected under attack; logging every
    // one at warning level turns a flood into a disk-I/O amplifier. Metrics
    // still count them.
    if matches!(
        err.status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) {
        debug!(
            client = %source.client_ip, peer = %source.peer,
            status = err.status.as_u16(),
            reason = err.message,
            "request rejected"
        );
    } else {
        warn!(
            client = %source.client_ip, peer = %source.peer,
            status = err.status.as_u16(),
            reason = err.message,
            "request rejected"
        );
    }
    forward::error_response_for_with_stealth(err, accepts_html, stealth)
}

pub(crate) async fn process_payload(
    parts: http::request::Parts,
    payload: RequestPayload,
    source: ClientSource,
    config: &Arc<CompiledConfig>,
    context: &Context,
    inspection: InspectionGuard,
) -> Response<ProxyBody> {
    let accepts_html = error_page::accepts_html(&parts.headers);
    match process(parts, payload, source, config, context, None, inspection).await {
        Ok(response) => response,
        Err(err) => rejected_for(context, config, source, &err, accepts_html),
    }
}

fn is_websocket_upgrade(request: &Request<Incoming>) -> bool {
    request.version() == http::Version::HTTP_11
        && request.method() == http::Method::GET
        && header_has_token(request.headers(), CONNECTION, "upgrade")
        && request
            .headers()
            .get(UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"))
}

/// Standard method names are upper case on the wire. A token that differs only
/// in case (`get`, `pOsT`) is a valid extension method to HTTP parsers, so
/// servers and frameworks that compare methods case-sensitively can be
/// bypassed by it (CVE-2026-111235, OpenNMS REST filters). Such tokens have no
/// practical legitimate use, so they are rejected before rule evaluation.
/// Custom methods that are not case variants of a standard one still pass.
fn non_canonical_method(method: &http::Method) -> bool {
    const STANDARD_METHODS: &[&str] = &[
        "GET",
        "HEAD",
        "POST",
        "PUT",
        "DELETE",
        "CONNECT",
        "OPTIONS",
        "TRACE",
        "PATCH",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
        "REPORT",
        "SEARCH",
        "MKCALENDAR",
        "ACL",
        "PURGE",
        "M-SEARCH",
        "NOTIFY",
        "SUBSCRIBE",
        "UNSUBSCRIBE",
    ];

    let name = method.as_str();
    let upper = name.to_ascii_uppercase();
    name != upper && STANDARD_METHODS.contains(&upper.as_str())
}

fn header_has_token(headers: &HeaderMap, name: http::header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().ok().is_some_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

fn record_behavior(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
    status: StatusCode,
    config: &CompiledConfig,
    soft_404: bool,
) {
    record_behavior_fields(
        context,
        source,
        Some(parts),
        &parts.method,
        parts.uri.path(),
        &parts.headers,
        status,
        config,
        soft_404,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_behavior_fields(
    context: &Context,
    source: ClientSource,
    parts: Option<&http::request::Parts>,
    method: &http::Method,
    path: &str,
    req_headers: &HeaderMap,
    status: StatusCode,
    config: &CompiledConfig,
    soft_404: bool,
) {
    let framework_prefetch = crate::protection::is_framework_prefetch(method, path, req_headers);
    let outcome = context.protection.observe_response_with_context(
        source.client_ip,
        path,
        status,
        &config.protection,
        soft_404,
        framework_prefetch,
    );
    if context
        .protection
        .auth_success(source.client_ip, method, path, status, &config.protection)
    {
        crate::observations::auth_success();
    }

    if outcome.observed_not_found {
        context
            .metrics
            .behavior_not_found
            .fetch_add(1, Ordering::Relaxed);
    }
    if outcome.observed_auth_failure {
        context
            .metrics
            .behavior_auth_failures
            .fetch_add(1, Ordering::Relaxed);
        crate::observations::auth_failure();
    }
    if outcome.observed_sequence {
        context
            .metrics
            .behavior_sequence_events
            .fetch_add(1, Ordering::Relaxed);
    }

    if let Some(flag) = outcome.source {
        let blocked = flag.ban.is_some();
        let ban_seconds = flag.ban.map(|duration| duration.as_secs()).unwrap_or(0);
        match flag.signal {
            BehaviorSignal::Enumeration => {
                context
                    .metrics
                    .behavior_enumeration_flags
                    .fetch_add(1, Ordering::Relaxed);
                let ratio = if flag.requests == 0 {
                    0.0
                } else {
                    f64::from(flag.not_found) / f64::from(flag.requests)
                };
                warn!(
                    client = %source.client_ip, peer = %source.peer,
                    signal = flag.signal.as_str(),
                    path = %crate::decoy::log_path(path),
                    requests = flag.requests,
                    not_found = flag.not_found,
                    ratio,
                    distinct_paths = flag.distinct_paths,
                    threshold = config.protection.behavior.enumeration.distinct_paths,
                    action = flag.action.as_str(),
                    blocked,
                    ban_seconds,
                    "behavior threshold reached"
                );
            }
            BehaviorSignal::AuthAbuse => {
                context
                    .metrics
                    .behavior_auth_flags
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    client = %source.client_ip, peer = %source.peer,
                    signal = flag.signal.as_str(),
                    path = %crate::decoy::log_path(path),
                    auth_failures = flag.auth_failures,
                    threshold = config.protection.behavior.auth.min_failures,
                    action = flag.action.as_str(),
                    blocked,
                    ban_seconds,
                    "behavior threshold reached"
                );
            }
            BehaviorSignal::Scraping => {
                context
                    .metrics
                    .behavior_scraping_flags
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    client = %source.client_ip, peer = %source.peer,
                    signal = flag.signal.as_str(),
                    path = %crate::decoy::log_path(path),
                    content = flag.content,
                    distinct_paths = flag.distinct_paths,
                    threshold = config.protection.behavior.scraping.distinct_paths,
                    action = flag.action.as_str(),
                    blocked,
                    ban_seconds,
                    "behavior threshold reached"
                );
            }
        }
        if blocked {
            context
                .metrics
                .behavior_blocked
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    if let Some(flag) = outcome.global {
        context
            .metrics
            .behavior_global_auth_flags
            .fetch_add(1, Ordering::Relaxed);
        let blocked =
            flag.action == crate::config::BehaviorAction::Block && config.mode().is_blocking();
        warn!(
            failures = flag.failures,
            window_secs = flag.window.as_secs(),
            threshold = config.protection.behavior.global_auth.min_failures,
            action = flag.action.as_str(),
            blocked,
            ban_seconds = if blocked { flag.ban.as_secs() } else { 0 },
            "behavioral global authentication abuse detected"
        );
        if blocked {
            context
                .metrics
                .behavior_blocked
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    if let Some(flag) = outcome.sequence {
        record_sequence_flag(context, source, config, parts, path, flag);
    }
}

fn record_sequence(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    kind: SequenceKind,
    path: &str,
    category: Option<&str>,
) {
    record_sequence_with_coupling(context, source, config, None, kind, path, category);
}

fn record_sequence_with_coupling(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    parts: Option<&http::request::Parts>,
    kind: SequenceKind,
    path: &str,
    category: Option<&str>,
) -> crate::protection::SequenceOutcome {
    let coupling = crate::decoy::active(config).then_some(&config.decoys.coupling);
    let outcome = context.protection.observe_sequence_with_coupling(
        source.client_ip,
        &config.protection,
        coupling,
        kind,
        path,
        category,
    );
    if outcome.recorded {
        context
            .metrics
            .behavior_sequence_events
            .fetch_add(1, Ordering::Relaxed);
    }
    if let Some(flag) = outcome.flag {
        record_sequence_flag(context, source, config, parts, path, flag);
    }
    outcome
}

fn jwt_probe_rule_key(reason: &str) -> &'static str {
    if reason.contains("origin public key") {
        "public-key-confusion"
    } else if reason.contains("asymmetric origin") {
        "algorithm-downgrade"
    } else if reason.contains("header is too large") {
        "oversized-header"
    } else if reason.contains("too large") {
        "oversized-token"
    } else if reason.contains("must be a scalar") {
        "scalar-identity-claim"
    } else if reason.contains("query operator") {
        "query-operator-claim"
    } else if reason.contains("duplicate keys") {
        "duplicate-keys"
    } else if reason.contains("not valid base64url") {
        "malformed-base64"
    } else if reason.contains("nested too deeply") {
        "nested-json"
    } else {
        "policy-violation"
    }
}

fn observe_probing_and_under_fire(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    parts: &http::request::Parts,
    inspected_body: &[u8],
    category: &str,
    rule: &str,
) -> u32 {
    let mut session_tainted_blocks = 0u32;
    if config.protection.behavior.session.enabled
        && !config.protection.behavior.session.taint_ttl.is_zero()
    {
        let cookies = crate::request_view::cookie_pairs(&parts.headers);
        let bearer = crate::protection::bearer_token(&parts.headers);
        if !cookies.is_empty() || bearer.is_some() {
            let host = session_host(parts);
            let (blocks, flag) = context.protection.observe_tainted_session_block(
                &host,
                &cookies,
                bearer,
                source.client_ip,
                &config.protection,
            );
            session_tainted_blocks = blocks;
            if let Some(flag) = flag {
                context
                    .metrics
                    .behavior_sequence_flags
                    .fetch_add(1, Ordering::Relaxed);
                let enforced = flag.ban.is_some();
                let ban_seconds = flag.ban.map(|duration| duration.as_secs()).unwrap_or(0);
                warn!(
                    client = %source.client_ip, peer = %source.peer,
                    signal = "session-taint",
                    fast_track = true,
                    session = %flag.session_fingerprint,
                    session_blocks = flag.blocks,
                    cross_ip = flag.cross_ip,
                    path = %crate::decoy::log_path(parts.uri.path()),
                    action = flag.action.as_str(),
                    blocked = enforced,
                    ban_seconds,
                    "tainted session cross-IP fast-ban triggered"
                );
                if enforced {
                    context
                        .metrics
                        .behavior_blocked
                        .fetch_add(1, Ordering::Relaxed);
                    if crate::decoy::active(config) {
                        crate::decoy::metrics::bump(
                            &context.metrics.decoys.coupling
                                [crate::decoy::metrics::COUPLING_FAST_BANNED],
                        );
                    }
                } else if flag.action == crate::config::BehaviorAction::Block
                    && !config.mode().is_blocking()
                    && crate::decoy::active(config)
                {
                    crate::decoy::metrics::bump(
                        &context.metrics.decoys.coupling
                            [crate::decoy::metrics::COUPLING_FAST_BAN_DETECTED],
                    );
                }
            }
        }
    }
    let payload_fp = crate::protection::probe_fingerprint(
        &parts.method,
        parts.uri.path(),
        parts.uri.query(),
        &parts.headers,
        inspected_body,
    );
    let rule_key = format!("{category}/{rule}");
    if let Some(flag) = context.protection.observe_probing(
        source.client_ip,
        &config.protection,
        parts.uri.path(),
        &rule_key,
        payload_fp,
    ) {
        context
            .metrics
            .behavior_probing_flags
            .fetch_add(1, Ordering::Relaxed);
        let enforced = flag.ban.is_some();
        let ban_seconds = flag.ban.map(|duration| duration.as_secs()).unwrap_or(0);
        warn!(
            client = %source.client_ip, peer = %source.peer,
            signal = "probing",
            path = %crate::decoy::log_path(parts.uri.path()),
            blocks = flag.blocks,
            distinct_probes = flag.distinct_probes,
            distinct_rules = flag.distinct_rules,
            action = flag.action.as_str(),
            blocked = enforced,
            ban_seconds,
            "behavior evasion probing threshold reached"
        );
        if enforced {
            context
                .metrics
                .behavior_blocked
                .fetch_add(1, Ordering::Relaxed);
            let engaged = context.protection.is_shadow_qualified(
                source.client_ip,
                &config.protection,
                &config.decoys.coupling,
                true,
            );
            taint_session_from_parts(context, source, parts, config, engaged);
        }
    }
    let mut under_fire_blocks = 0u32;
    if let Some(flag) = context.protection.observe_under_fire(
        source.client_ip,
        &config.protection,
        parts.uri.path(),
    ) {
        under_fire_blocks = flag
            .route_blocks
            .max(config.protection.behavior.under_fire.min_blocks);
        if flag.newly_triggered {
            context
                .metrics
                .behavior_under_fire_flags
                .fetch_add(1, Ordering::Relaxed);
        }
        let enforced = flag.ban.is_some();
        let ban_seconds = flag.ban.map(|duration| duration.as_secs()).unwrap_or(0);
        warn!(
            client = %source.client_ip, peer = %source.peer,
            signal = "under-fire",
            path = %crate::decoy::log_path(parts.uri.path()),
            route_blocks = flag.route_blocks,
            distinct_sources = flag.distinct_sources,
            newly_triggered = flag.newly_triggered,
            action = flag.action.as_str(),
            blocked = enforced,
            ban_seconds,
            "route under-fire distributed fuzzing mitigation active"
        );
        if enforced {
            context
                .metrics
                .behavior_blocked
                .fetch_add(1, Ordering::Relaxed);
            let engaged = context.protection.is_shadow_qualified(
                source.client_ip,
                &config.protection,
                &config.decoys.coupling,
                true,
            );
            taint_session_from_parts(context, source, parts, config, engaged);
        }
    }
    context
        .protection
        .probing_origin_blocks(source.client_ip, &config.protection)
        .max(session_tainted_blocks)
        .max(under_fire_blocks)
}

/// Couple response-phase rule blocks (or detections) into behavioral
/// sequence/probing/under-fire tracking, Gravity penalties, and confirmed-attacker
/// Oracle Degradation.
fn apply_response_block_coupling(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
    inspected_body: &[u8],
    mut response: Response<ProxyBody>,
) -> Response<ProxyBody> {
    let Some(info) = response
        .extensions_mut()
        .remove::<crate::proxy::response::ResponseBlockInfo>()
    else {
        return response;
    };
    let seq_outcome = record_sequence_with_coupling(
        context,
        source,
        config,
        Some(parts),
        SequenceKind::RuleBlock,
        parts.uri.path(),
        Some(info.category.as_str()),
    );
    if info.enforced && crate::decoy::active(config) {
        context.protection.penalize_decoy_gravity(
            source.client_ip,
            &config.protection,
            &config.decoys.coupling,
        );
    }
    if info.enforced && (info.category == "response-dlp" || seq_outcome.decoy_origin_blocks > 0) {
        taint_session_from_parts(context, source, parts, config, true);
    }
    let probing_blocks = observe_probing_and_under_fire(
        context,
        source,
        config,
        parts,
        inspected_body,
        &info.category,
        &info.rule,
    );
    // An already Tier-2 decoy-engaged attacker hitting response-phase DLP
    // immediately qualifies for oracle degradation so even the first blocked
    // bulk PII/PAN exfiltration returns a camouflaged empty response rather
    // than exposing a 403 WAF oracle.
    let degrade_decoy_blocks = if info.enforced
        && info.category == "response-dlp"
        && seq_outcome.decoy_origin_blocks > 0
    {
        seq_outcome
            .decoy_origin_blocks
            .max(config.decoys.coupling.oracle_degradation.min_blocks)
    } else {
        seq_outcome.decoy_origin_blocks
    };
    if info.enforced
        && let Some(mut degraded) = crate::decoy::degraded_block_response(
            parts,
            config,
            source,
            degrade_decoy_blocks,
            probing_blocks,
        )
    {
        crate::decoy::metrics::bump(
            &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_ORACLE_DEGRADED],
        );
        info!(
            event = "decoy.oracle_degraded",
            phase = "response",
            client = %source.client_ip, peer = %source.peer,
            method = %parts.method,
            path = %crate::decoy::log_path(parts.uri.path()),
            origin_blocks = degrade_decoy_blocks.max(probing_blocks),
            mode = config.decoys.coupling.oracle_degradation.mode.as_str(),
            status = degraded.status().as_u16(),
            "replaced WAF block with degraded decoy oracle response"
        );
        degraded
            .extensions_mut()
            .insert(crate::proxy::response::RuleGenerated);
        return degraded;
    }
    response
}

pub(crate) fn propagate_session_decoy_coupling(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
) {
    let cookies = crate::request_view::cookie_pairs(&parts.headers);
    let bearer = crate::protection::bearer_token(&parts.headers);
    if cookies.is_empty() && bearer.is_none() {
        return;
    }
    let host = session_host(parts);
    context.protection.record_recent_session(
        source.client_ip,
        &host,
        &cookies,
        bearer,
        &config.protection,
    );
    if !crate::decoy::active(config)
        || !config.decoys.coupling.enabled
        || !config.protection.behavior.enabled
        || !config.protection.behavior.session.enabled
        || !config.protection.behavior.session.propagate_decoy_coupling
        || config.protection.behavior.session.taint_ttl.is_zero()
        || crate::decoy::exempt(source.client_ip, &config.protection)
    {
        return;
    }
    if context.protection.is_shadow_qualified(
        source.client_ip,
        &config.protection,
        &config.decoys.coupling,
        true,
    ) {
        if let Some(evidence) = context.protection.bind_engaged_ip_session_taint(
            &host,
            &cookies,
            bearer,
            source.client_ip,
            &config.protection,
        ) {
            info!(
                signal = "engaged-ip-session",
                session = %evidence.fingerprint(),
                client = %source.client_ip,
                peer = %source.peer,
                ttl_seconds = config.protection.behavior.session.taint_ttl.as_secs(),
                "bound authenticated session from decoy-engaged IP for cross-IP propagation"
            );
        }
        return;
    }
    let Some(evidence) = context.protection.propagate_decoy_session_taint(
        &host,
        &cookies,
        bearer,
        source.client_ip,
        &config.protection,
    ) else {
        return;
    };
    let newly_engaged = context.protection.inherit_decoy_engagement(
        source.client_ip,
        &config.protection,
        &config.decoys.coupling,
    );
    if newly_engaged {
        crate::decoy::metrics::bump(
            &context.metrics.decoys.coupling[crate::decoy::metrics::COUPLING_ENGAGED],
        );
        info!(
            signal = "session-taint",
            session = %evidence.fingerprint(),
            client = %source.client_ip,
            peer = %source.peer,
            ttl_seconds = config.decoys.coupling.engagement_ttl.as_secs(),
            "decoy active engagement inherited from tainted session across IP rotation"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_dlp_action(
    config: &CompiledConfig,
    protection: &ProtectionState,
    admin_access: &AdminAccessState,
    source_ip: IpAddr,
    host: &str,
    uri_path: &str,
    headers: &http::HeaderMap,
    active: bool,
    excluded: bool,
    scope: crate::config::EmailDlpScope,
    exempt_operators: bool,
    include_probing: bool,
) -> crate::proxy::response::ResponseDlpAction {
    if !active || excluded {
        return crate::proxy::response::ResponseDlpAction::Skip;
    }
    let normalized = normalize_ip(source_ip);
    if exempt_operators {
        if crate::protection::is_allowlisted(normalized, &config.protection.allowlist) {
            return crate::proxy::response::ResponseDlpAction::Skip;
        }
        if config.admin_access.enabled {
            let forms = crate::request_view::path_forms(uri_path);
            if config.admin_access.has_operator_open_override(
                admin_access,
                normalized,
                &forms,
                std::time::Instant::now(),
            ) {
                return crate::proxy::response::ResponseDlpAction::Skip;
            }
        }
    }
    let cookies = crate::request_view::cookie_pairs(headers);
    let bearer = crate::protection::bearer_token(headers);
    if protection.is_confirmed_attacker_for_dlp(
        source_ip,
        host,
        &cookies,
        bearer,
        &config.protection,
        &config.decoys.coupling,
        crate::decoy::active(config),
        include_probing,
    ) {
        return crate::proxy::response::ResponseDlpAction::Block;
    }
    match scope {
        crate::config::EmailDlpScope::Tiered => crate::proxy::response::ResponseDlpAction::Mask,
        crate::config::EmailDlpScope::All => crate::proxy::response::ResponseDlpAction::Block,
        crate::config::EmailDlpScope::Engaged => crate::proxy::response::ResponseDlpAction::Skip,
    }
}

pub(crate) fn resolve_email_dlp_action(
    config: &CompiledConfig,
    protection: &ProtectionState,
    admin_access: &AdminAccessState,
    source_ip: IpAddr,
    host: &str,
    uri_path: &str,
    headers: &http::HeaderMap,
) -> crate::proxy::response::ResponseDlpAction {
    let policy = &config.limits.response_dlp.email;
    resolve_dlp_action(
        config,
        protection,
        admin_access,
        source_ip,
        host,
        uri_path,
        headers,
        policy.is_active(),
        policy.is_path_excluded(uri_path),
        policy.scope,
        policy.exempt_operators,
        policy.include_probing,
    )
}

pub(crate) fn resolve_user_directory_dlp_action(
    config: &CompiledConfig,
    protection: &ProtectionState,
    admin_access: &AdminAccessState,
    source_ip: IpAddr,
    host: &str,
    uri_path: &str,
    headers: &http::HeaderMap,
) -> crate::proxy::response::ResponseDlpAction {
    let policy = &config.limits.response_dlp.user_directory;
    resolve_dlp_action(
        config,
        protection,
        admin_access,
        source_ip,
        host,
        uri_path,
        headers,
        policy.is_active(),
        policy.is_path_excluded(uri_path),
        policy.scope,
        policy.exempt_operators,
        policy.include_probing,
    )
}

fn email_dlp_action(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
) -> crate::proxy::response::ResponseDlpAction {
    let host = session_host(parts);
    resolve_email_dlp_action(
        config,
        &context.protection,
        &context.admin_access,
        source.client_ip,
        &host,
        parts.uri.path(),
        &parts.headers,
    )
}

fn user_directory_dlp_action(
    context: &Context,
    config: &CompiledConfig,
    source: ClientSource,
    parts: &http::request::Parts,
) -> crate::proxy::response::ResponseDlpAction {
    let host = session_host(parts);
    resolve_user_directory_dlp_action(
        config,
        &context.protection,
        &context.admin_access,
        source.client_ip,
        &host,
        parts.uri.path(),
        &parts.headers,
    )
}

fn should_buffer_user_directory_dlp(
    config: &CompiledConfig,
    req_path: &str,
    resp_headers: &http::HeaderMap,
    action: crate::proxy::response::ResponseDlpAction,
) -> bool {
    action != crate::proxy::response::ResponseDlpAction::Skip
        && config.limits.response_dlp.user_directory.is_active()
        && !config
            .limits
            .response_dlp
            .user_directory
            .is_path_excluded(req_path)
        && crate::response_dlp::should_buffer_for_user_directory(resp_headers)
}

fn need_response_dlp(
    config: &CompiledConfig,
    req_path: &str,
    resp_headers: &http::HeaderMap,
    email_action: crate::proxy::response::ResponseDlpAction,
    user_directory_action: crate::proxy::response::ResponseDlpAction,
) -> bool {
    let need_cc = config.limits.response_dlp.credit_card.is_active()
        && !config
            .limits
            .response_dlp
            .credit_card
            .is_path_excluded(req_path)
        && crate::response_dlp::should_buffer_for_dlp(resp_headers);
    let need_email = match email_action {
        crate::proxy::response::ResponseDlpAction::Skip => false,
        crate::proxy::response::ResponseDlpAction::Mask => {
            config.limits.response_dlp.email.is_active()
                && !config.limits.response_dlp.email.is_path_excluded(req_path)
                && crate::response_dlp::should_buffer_for_email_masking(
                    resp_headers,
                    config.limits.response_dlp.email.include_sqlite_dump,
                )
        }
        crate::proxy::response::ResponseDlpAction::Block => {
            config.limits.response_dlp.email.is_active()
                && !config.limits.response_dlp.email.is_path_excluded(req_path)
                && crate::response_dlp::should_buffer_for_email_dlp(
                    resp_headers,
                    config.limits.response_dlp.email.include_sqlite_dump,
                )
        }
    };
    let need_user_directory =
        should_buffer_user_directory_dlp(config, req_path, resp_headers, user_directory_action);
    need_cc || need_email || need_user_directory
}

fn taint_session_from_parts(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
    config: &CompiledConfig,
    decoy_cors_immune: bool,
) {
    if !config.protection.behavior.session.enabled
        || config.protection.behavior.session.taint_ttl.is_zero()
    {
        return;
    }
    let cookies = crate::request_view::cookie_pairs(&parts.headers);
    let bearer = crate::protection::bearer_token(&parts.headers);
    if !cookies.is_empty() || bearer.is_some() {
        context.protection.taint_session(
            &session_host(parts),
            &cookies,
            bearer,
            source.client_ip,
            &config.protection,
            decoy_cors_immune,
        );
    }
    taint_recent_sessions_for_ip(context, source, config, decoy_cors_immune);
}

fn taint_recent_sessions_for_ip(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    decoy_cors_immune: bool,
) {
    for evidence in context.protection.taint_recent_sessions(
        source.client_ip,
        &config.protection,
        decoy_cors_immune,
    ) {
        info!(
            signal = "retroactive-ip-session",
            session = %evidence.fingerprint(),
            client = %source.client_ip,
            peer = %source.peer,
            decoy_coupled = decoy_cors_immune,
            ttl_seconds = config.protection.behavior.session.taint_ttl.as_secs(),
            "retroactively tainted recent authenticated session from confirmed attacker IP"
        );
    }
}

pub(crate) fn session_host(parts: &http::request::Parts) -> String {
    parts
        .uri
        .authority()
        .cloned()
        .or_else(|| {
            parts
                .headers
                .get(HOST)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<http::uri::Authority>().ok())
        })
        .map(|authority| authority.host().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

fn record_session_request(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
    config: &CompiledConfig,
) {
    if !config.protection.behavior.session.enabled {
        return;
    }
    let cookies = crate::request_view::cookie_pairs(&parts.headers);
    let bearer = crate::protection::bearer_token(&parts.headers);
    let host = session_host(parts);
    let country = config.geoip.lookup(source.client_ip);
    if let Some(evidence) =
        context
            .protection
            .observe_session_request(&host, &cookies, country, &config.protection)
    {
        warn!(
            client = %source.client_ip, peer = %source.peer,
            session = %evidence.fingerprint(),
            from = %evidence.from,
            to = %evidence.to,
            path = %crate::decoy::log_path(parts.uri.path()),
            "session country mismatch recorded as sequence evidence"
        );
        record_sequence(
            context,
            source,
            config,
            SequenceKind::SessionCountryMismatch,
            parts.uri.path(),
            None,
        );
    }
    if let Some(taint) = context.protection.observe_session_taint(
        &host,
        &cookies,
        bearer,
        source.client_ip,
        &config.protection,
    ) {
        warn!(
            client = %source.client_ip, peer = %source.peer,
            session = %taint.fingerprint(),
            path = %crate::decoy::log_path(parts.uri.path()),
            "cross-IP session taint recorded as sequence evidence"
        );
        record_sequence(
            context,
            source,
            config,
            SequenceKind::SessionTaint,
            parts.uri.path(),
            None,
        );
    }
}

fn record_session_response(
    context: &Context,
    source: ClientSource,
    parts: &http::request::Parts,
    headers: &HeaderMap,
    config: &CompiledConfig,
) {
    if !config.protection.behavior.session.enabled {
        return;
    }
    context.protection.observe_session_response(
        &session_host(parts),
        headers,
        config.geoip.lookup(source.client_ip),
        &config.protection,
    );
}

fn record_sequence_flag(
    context: &Context,
    source: ClientSource,
    config: &CompiledConfig,
    parts: Option<&http::request::Parts>,
    path: &str,
    flag: SequenceFlag,
) {
    context
        .metrics
        .behavior_sequence_flags
        .fetch_add(1, Ordering::Relaxed);
    let blocked = flag.ban.is_some();
    let ban_seconds = flag.ban.map(|duration| duration.as_secs()).unwrap_or(0);
    if flag.fast_track {
        let idx = if blocked {
            crate::decoy::metrics::COUPLING_FAST_BANNED
        } else {
            crate::decoy::metrics::COUPLING_FAST_BAN_DETECTED
        };
        crate::decoy::metrics::bump(&context.metrics.decoys.coupling[idx]);
    }
    warn!(
        client = %source.client_ip, peer = %source.peer,
        signal = "sequence",
        path = %crate::decoy::log_path(path),
        score = flag.score,
        score_short = flag.score_short,
        kinds = flag.kinds,
        windows = flag.windows,
        fast_track = flag.fast_track,
        threshold = config.protection.behavior.sequence.threshold,
        min_windows = config.protection.behavior.sequence.min_windows,
        min_dimensions = config.protection.behavior.sequence.min_dimensions,
        action = flag.action.as_str(),
        blocked,
        ban_seconds,
        "behavior sequence threshold reached"
    );
    if blocked {
        context
            .metrics
            .behavior_blocked
            .fetch_add(1, Ordering::Relaxed);
        if let Some(parts) = parts {
            let engaged = context.protection.is_shadow_qualified(
                source.client_ip,
                &config.protection,
                &config.decoys.coupling,
                true,
            );
            taint_session_from_parts(context, source, parts, config, engaged);
        }
    }
}

fn record_upstream_error(context: &Context, err: &HttpError) {
    if matches!(
        err.status,
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ) {
        crate::observations::service_failure(err.status == StatusCode::GATEWAY_TIMEOUT);
    }
    match err.status {
        StatusCode::GATEWAY_TIMEOUT => {
            context
                .metrics
                .upstream_timeouts
                .fetch_add(1, Ordering::Relaxed);
        }
        StatusCode::BAD_GATEWAY => {
            context
                .metrics
                .upstream_connect_errors
                .fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Wraps `process_inner` so a request Kunato rejected on its own (malformed
/// body, oversized upload, charset, hardening, and so on) still contributes
/// continuity evidence. Upstream responses and rule blocks are recorded at
/// their own decision points.
async fn process(
    parts: http::request::Parts,
    payload: RequestPayload,
    source: ClientSource,
    config: &Arc<CompiledConfig>,
    context: &Context,
    upgrade: Option<Upgrade>,
    inspection: InspectionGuard,
) -> Result<Response<ProxyBody>, HttpError> {
    let sequence_uri = (config.protection.behavior.sequence.enabled
        || (crate::decoy::active(config) && config.decoys.coupling.enabled))
        .then(|| parts.uri.clone());
    let result = process_inner(parts, payload, source, config, context, upgrade, inspection).await;
    if let (Some(uri), Err(error)) = (sequence_uri, &result)
        && error.status.is_client_error()
        && error.status != StatusCode::TOO_MANY_REQUESTS
    {
        record_sequence_with_coupling(
            context,
            source,
            config,
            None,
            SequenceKind::StructuralReject,
            uri.path(),
            None,
        );
        if crate::decoy::active(config) {
            context.protection.penalize_decoy_gravity(
                source.client_ip,
                &config.protection,
                &config.decoys.coupling,
            );
        }
    }
    result
}

async fn process_inner(
    mut parts: http::request::Parts,
    payload: RequestPayload,
    source: ClientSource,
    config: &Arc<CompiledConfig>,
    context: &Context,
    upgrade: Option<Upgrade>,
    mut inspection: InspectionGuard,
) -> Result<Response<ProxyBody>, HttpError> {
    let accepts_html = error_page::accepts_html(&parts.headers);
    // The request entry points enforce this before buffering the body. Repeat
    // it here so a direct `process_payload` caller cannot skip the policy.
    if let Some(err) = host_policy_error(context, config, &mut parts, source) {
        return Err(err);
    }
    if let Some(err) = request_head_error(config, &parts) {
        return Err(err);
    }
    record_session_request(context, source, &parts, config);
    if crate::decoy::active(config)
        && parts
            .extensions
            .get::<crate::decoy::HeadChecked>()
            .is_none()
    {
        if let Some(error) = admission_error(context, source, &parts, config) {
            return Err(error);
        }
        if let Some(response) = maintenance_response(context, &parts) {
            return Ok(response);
        }
        propagate_session_decoy_coupling(context, config, source, &parts);
        if let Some(target) = crate::decoy::match_shadow_route(
            &parts,
            config,
            source,
            &context.protection,
            &context.admin_access,
        ) {
            return Ok(finish_local_decoy_body(
                context,
                config,
                source,
                &mut parts,
                payload.prefix.as_ref(),
                target,
                payload.truncated,
            ));
        }
        if let Some(response) = admin_access_response(context, config, source, &parts) {
            return Ok(response);
        }
        if let Some(target) = crate::decoy::match_mcp_owned(&parts, config) {
            return Ok(finish_local_decoy_body(
                context,
                config,
                source,
                &mut parts,
                payload.prefix.as_ref(),
                target,
                payload.truncated,
            ));
        }
        if let Some(response) = decoy_head(context, config, source, &mut parts) {
            return Ok(response);
        }
        if let Some(error) = decoy_gravity_error(context, config, source, &parts).await {
            return Err(error);
        }
    }
    let decoy_observation = parts.extensions.remove::<crate::decoy::Observation>();
    let body = &payload.prefix;
    if payload.truncated {
        context
            .metrics
            .request_truncated
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            client = %source.client_ip, peer = %source.peer,
            limit = config.limits.max_body_bytes,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request body truncated for inspection"
        );
    }

    let graphql_path = config.limits.graphql.enabled
        && crate::request_view::path_forms(parts.uri.path())
            .iter()
            .any(|form| config.limits.graphql.matches_path(form));
    let body_rules = config.has_body_target_rules();
    let body_rules_exempt = config.is_content_route(&parts.method, &parts.uri);
    // Forms already have their own complete-body guard. Hardening only forces
    // body inspection for text-like bodies that no other policy consumes, so a
    // disabled form guard still permits streaming a large form.
    let hardening_body = !body.is_empty()
        && crate::hardening::body_is_inspectable(&parts.headers)
        && !crate::form::is_form(&parts.headers)
        && (config.limits.hardening.ssrf.enabled
            || config.limits.hardening.duplicates.enabled
            || config.limits.hardening.redirects.enabled);
    let php_profile = config.php.matches(&parts);
    let saml_body = config.limits.saml.mode != SamlInspection::Off
        && crate::saml::is_saml_request(parts.uri.query(), &parts.headers);
    let form_body = crate::form::is_form(&parts.headers);
    let inspect_form = form_body && (config.limits.form.enabled || php_profile);
    if php_profile && config.php.block_multipart && crate::upload::is_multipart(&parts.headers) {
        crate::observations::reject(crate::console::model::RejectionReason::PhpRequest);
        context
            .metrics
            .php_request_rejected
            .fetch_add(1, Ordering::Relaxed);
        return Err(HttpError::new(
            StatusCode::FORBIDDEN,
            "multipart is disabled by the PHP profile",
        ));
    }
    // An enabled JWT policy scans the request body, so it is a body-inspection
    // consumer: it must see a fully decoded body and the strict over-limit
    // rejection must apply, like every other body policy.
    let jwt_body = config.limits.jwt.enabled;
    let inspect_body =
        (body_rules && !body_rules_exempt) || graphql_path || hardening_body || jwt_body;
    let inspect_multipart = config.limits.upload_inspection != UploadInspection::Off
        && crate::upload::is_multipart(&parts.headers)
        && !body.is_empty();
    let inspect_raw_body = config.limits.upload_inspection != UploadInspection::Off
        && !crate::upload::is_multipart(&parts.headers)
        && !body.is_empty()
        && crate::upload::wants_raw_inspection(&parts.method, &parts.uri, &parts.headers);
    let inspect_uploads = inspect_multipart || inspect_raw_body;
    let encoded = parts.headers.contains_key(CONTENT_ENCODING);
    let ghost_mcp = crate::decoy::is_ghost_mcp_candidate(&parts, config);
    let decode_body = inspect_body
        || ((inspect_uploads
            || inspect_form
            || saml_body
            || (config.decoys.observation.body
                && decoy_observation.is_some()
                && !body_rules_exempt)
            || ghost_mcp)
            && encoded);
    if (decode_body || inspect_uploads || inspect_form)
        && !body.is_empty()
        && let Some(charset) = if encoded {
            crate::decoding::declared_charset(&parts.headers)
        } else {
            crate::decoding::uninspectable_charset(&parts.headers, body)
        }
    {
        // Inspecting the bytes as UTF-8 while the origin reads another
        // encoding would let the body carry any payload past the rules.
        warn!(
            client = %source.client_ip, peer = %source.peer,
            charset = %charset,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request body charset cannot be inspected; rejecting"
        );
        return Err(HttpError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported request body charset",
        ));
    }
    if (decode_body || inspect_uploads) && !body.is_empty() {
        // The read path reserved only the raw prefix. For an encoded body,
        // reserve the bounded decompression output first; the decoded-form
        // worst case is reserved after decompression, when the actual size is
        // known. An uncompressed body already has its worst-case form share.
        let raw_reservation = if encoded {
            body.len().saturating_add(config.limits.max_body_bytes)
        } else {
            request_inspection_bytes(config, body.len())
        };
        if !grow_inspection_to(&mut inspection, raw_reservation) {
            context.record_overloaded();
            return Err(inspection_capacity_error());
        }
    }
    let body_truncated;
    let mut body_was_decoded = false;
    let mut body_decoded_available = !encoded;
    let decode_outcome = if decode_body && encoded {
        let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                warn!("body decode semaphore is closed");
                return Err(HttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "request inspection unavailable",
                ));
            }
        };
        let raw = payload.prefix.clone();
        let headers = parts.headers.clone();
        let limit = config.limits.max_body_bytes;
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crate::decoding::decode_body_for_inspection(&raw, &headers, limit)
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                warn!(error = %error, "body decode task failed");
                return Err(HttpError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "request body decode failed",
                ));
            }
        }
    } else if decode_body {
        crate::decoding::decode_body_for_inspection(
            body,
            &parts.headers,
            config.limits.max_body_bytes,
        )
    } else {
        crate::decoding::DecodeOutcome::NotEncoded
    };
    let mut inspected_body: Bytes = match decode_outcome {
        crate::decoding::DecodeOutcome::NotEncoded => {
            if decode_body {
                body_decoded_available = true;
            }
            body_truncated = payload.truncated;
            payload.prefix.clone()
        }
        crate::decoding::DecodeOutcome::Decoded {
            body: decoded,
            complete,
        } => {
            let strict = config.limits.body_inspection == BodyInspection::Strict;
            if !complete || (payload.truncated && !strict) {
                context
                    .metrics
                    .request_decode_truncated
                    .fetch_add(1, Ordering::Relaxed);
                warn!(
                    client = %source.client_ip, peer = %source.peer,
                    limit = config.limits.max_body_bytes,
                    path = %crate::decoy::log_path(parts.uri.path()),
                    decoded_complete = complete,
                    raw_truncated = payload.truncated,
                    "request body could not be fully decoded for inspection; rejecting"
                );
                return Err(HttpError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large to inspect",
                ));
            }
            body_truncated = payload.truncated;
            body_was_decoded = true;
            body_decoded_available = true;
            Bytes::from(decoded)
        }
        crate::decoding::DecodeOutcome::Unsupported => {
            context
                .metrics
                .request_decode_skipped
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                "request body encoding cannot be inspected; rejecting"
            );
            return Err(HttpError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported request body encoding",
            ));
        }
        crate::decoding::DecodeOutcome::Malformed => {
            context
                .metrics
                .request_decode_skipped
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                "request body encoding is malformed; rejecting"
            );
            return Err(HttpError::new(
                StatusCode::BAD_REQUEST,
                "malformed request body encoding",
            ));
        }
    };
    // The pre-decode check above cannot see an encoding hidden behind
    // Content-Encoding, a BOM-less wide encoding, or an in-band XML
    // declaration. Run it again on the bytes the rules are about to inspect.
    if (decode_body || inspect_uploads || inspect_form)
        && let Some(charset) =
            crate::decoding::uninspectable_charset(&parts.headers, inspected_body.as_ref())
    {
        warn!(
            client = %source.client_ip, peer = %source.peer,
            charset = %charset,
            path = %crate::decoy::log_path(parts.uri.path()),
            "decoded request body charset cannot be inspected; rejecting"
        );
        return Err(HttpError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported request body charset",
        ));
    }
    if inspect_body || inspect_uploads || inspect_form {
        let (depth_err, key_err) = if inspected_body.len() >= 64 * 1024 {
            let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    warn!("structured body inspection semaphore is closed");
                    return Err(HttpError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "request inspection unavailable",
                    ));
                }
            };
            let headers = parts.headers.clone();
            let raw = inspected_body.clone();
            let max_keys = config.limits.json.max_keys;
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let depth = crate::decoding::structured_body_depth_error(&headers, raw.as_ref());
                let keys = if depth.is_none() {
                    crate::decoding::structured_body_key_limit_error(
                        &headers,
                        raw.as_ref(),
                        max_keys,
                    )
                } else {
                    None
                };
                (depth, keys)
            })
            .await
            {
                Ok(result) => result,
                Err(error) => {
                    warn!(error = %error, "structured body inspection task failed");
                    return Err(HttpError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "request inspection failed",
                    ));
                }
            }
        } else {
            let depth = crate::decoding::structured_body_depth_error(
                &parts.headers,
                inspected_body.as_ref(),
            );
            let keys = if depth.is_none() {
                crate::decoding::structured_body_key_limit_error(
                    &parts.headers,
                    inspected_body.as_ref(),
                    config.limits.json.max_keys,
                )
            } else {
                None
            };
            (depth, keys)
        };
        if let Some(kind) = depth_err {
            warn!(
                client = %source.client_ip, peer = %source.peer,
                kind,
                path = %crate::decoy::log_path(parts.uri.path()),
                "structured request body is nested too deeply; rejecting"
            );
            return Err(HttpError::new(
                StatusCode::BAD_REQUEST,
                "structured request body nesting too deep",
            ));
        }
        if let Some(kind) = key_err {
            warn!(
                client = %source.client_ip, peer = %source.peer,
                kind,
                limit = config.limits.json.max_keys,
                path = %crate::decoy::log_path(parts.uri.path()),
                "structured request body has too many keys; rejecting"
            );
            return Err(HttpError::new(
                StatusCode::BAD_REQUEST,
                "structured request body has too many keys",
            ));
        }
    }
    let saml_inspection = if saml_body {
        if body_truncated {
            crate::saml::inspect_truncated_request(
                parts.uri.query(),
                &parts.headers,
                inspected_body.as_ref(),
                &config.limits.saml,
            )
        } else if crate::saml::has_saml_hint(inspected_body.as_ref())
            && inspected_body.len() >= 64 * 1024
        {
            // Base64, DEFLATE, and XML tokenization are CPU-bound and the
            // message budget is per request. Run a large message on the
            // blocking pool behind the same bounded semaphore as upload
            // inspection so it cannot pin an async worker.
            let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    warn!("SAML inspection semaphore is closed");
                    return Err(HttpError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "SAML inspection unavailable",
                    ));
                }
            };
            let query = parts.uri.query().map(str::to_owned);
            let headers = parts.headers.clone();
            let body = inspected_body.clone();
            let limits = config.limits.saml;
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::saml::inspect_request(query.as_deref(), &headers, body.as_ref(), &limits)
            })
            .await
            {
                Ok(inspection) => inspection,
                Err(error) => {
                    warn!(error = %error, "SAML inspection task failed");
                    return Err(HttpError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "SAML inspection failed",
                    ));
                }
            }
        } else {
            crate::saml::inspect_request(
                parts.uri.query(),
                &parts.headers,
                inspected_body.as_ref(),
                &config.limits.saml,
            )
        }
    } else {
        None
    };
    if let Some(inspection) = saml_inspection {
        if let Some(finding) = inspection.blocking {
            crate::observations::reject(crate::console::model::RejectionReason::Saml);
            context
                .metrics
                .saml_rejected
                .fetch_add(1, Ordering::Relaxed);
            warn!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                finding = finding.as_str(),
                "SAML message rejected"
            );
            return Err(HttpError::new(finding.status(), finding.message()));
        }
        for finding in &inspection.findings {
            debug!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                finding = finding.as_str(),
                "SAML structural finding"
            );
        }
    }
    if body_was_decoded {
        // Charge the additional bytes produced by decompression before checking
        // memory-shedding capacity so compression bombs always consume per-source
        // inspection budget even under overload.
        let expansion = inspected_body.len().saturating_sub(body.len());
        if expansion > 0 {
            let decision = context.protection.charge_inspection(
                source.client_ip,
                &config.protection,
                expansion,
            );
            if let Some(err) = protection_error(
                context,
                source,
                config,
                Some((parts.method.as_str(), parts.uri.path())),
                decision,
            ) {
                return Err(err);
            }
        }
        // The decoded size is known now. Reserve the form-decoding worst case
        // on top of the raw prefix instead of reserving the full maximum for
        // every small compressed request.
        let target = body.len().saturating_add(
            inspected_body
                .len()
                .saturating_mul(REQUEST_INSPECTION_FACTOR),
        );
        if !grow_inspection_to(&mut inspection, target) {
            context.record_overloaded();
            return Err(inspection_capacity_error());
        }
    }
    if inspect_form {
        let form_result = if inspected_body.len() >= 64 * 1024 {
            let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    warn!("form inspection semaphore is closed");
                    return Err(HttpError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "form inspection unavailable",
                    ));
                }
            };
            let headers = parts.headers.clone();
            let raw = inspected_body.clone();
            let form_limits = config.limits.form.clone();
            let disabled_owned: Vec<String> = if php_profile && config.php.block_upload_progress {
                config.php.upload_progress_names.clone()
            } else {
                Vec::new()
            };
            match tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::form::inspect(
                    &headers,
                    raw.as_ref(),
                    body_truncated,
                    &form_limits,
                    &disabled_owned,
                )
            })
            .await
            {
                Ok(res) => res,
                Err(error) => {
                    warn!(error = %error, "form inspection task failed");
                    return Err(HttpError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "form inspection failed",
                    ));
                }
            }
        } else {
            let disabled_fields = if php_profile && config.php.block_upload_progress {
                config.php.upload_progress_names.as_slice()
            } else {
                &[]
            };
            crate::form::inspect(
                &parts.headers,
                inspected_body.as_ref(),
                body_truncated,
                &config.limits.form,
                disabled_fields,
            )
        };
        if let Err(violation) = form_result {
            use crate::form::Violation;
            crate::observations::reject(if violation == Violation::DisabledField {
                crate::console::model::RejectionReason::PhpRequest
            } else {
                crate::console::model::RejectionReason::Form
            });
            let status = match violation {
                Violation::Malformed => StatusCode::BAD_REQUEST,
                Violation::DisabledField => StatusCode::FORBIDDEN,
                _ => StatusCode::PAYLOAD_TOO_LARGE,
            };
            context
                .metrics
                .form_rejected
                .fetch_add(1, Ordering::Relaxed);
            if violation == Violation::DisabledField {
                context
                    .metrics
                    .php_request_rejected
                    .fetch_add(1, Ordering::Relaxed);
            }
            debug!(client = %source.client_ip, peer = %source.peer, path = %crate::decoy::log_path(parts.uri.path()), ?violation, "form request rejected");
            return Err(HttpError::new(status, violation.message()));
        }
    }
    if inspect_multipart {
        let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                warn!("upload inspection semaphore is closed");
                return Err(HttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upload inspection unavailable",
                ));
            }
        };
        let upload_headers = parts.headers.clone();
        let upload_body = inspected_body.clone();
        let metrics = Arc::clone(&context.metrics);
        let mode = config.limits.upload_inspection;
        let expansion = config.limits.upload_expansion;
        let image = config.limits.upload_image;
        let rejection = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            metrics
                .upload_inspection_active
                .fetch_add(1, Ordering::Relaxed);
            let _active = UploadInspectionActive(metrics);
            crate::upload::inspect_with_limits(
                &upload_headers,
                upload_body.as_ref(),
                mode,
                expansion,
                image,
            )
        })
        .await
        {
            Ok(rejection) => rejection,
            Err(error) => {
                warn!(error = %error, "upload inspection task failed");
                return Err(HttpError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upload inspection failed",
                ));
            }
        };
        if let Some(rejection) = rejection {
            crate::observations::reject(crate::console::model::RejectionReason::Upload);
            context
                .metrics
                .upload_rejected
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                filename = %rejection.filename,
                declared = rejection.declared.as_deref().unwrap_or("-"),
                kind = rejection.kind.as_str(),
                "upload content rejected"
            );
            return Err(HttpError::new(rejection.status(), rejection.message()));
        }
    }
    if inspect_raw_body {
        // The raw path expands gzip and ZIP archives exactly like the
        // multipart path, so it needs the same blocking-pool handoff and
        // upload semaphore. Running it on the async task let one request stall
        // every other connection while the archive expanded.
        let permit = match Arc::clone(&context.upload_slots).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => {
                warn!("upload inspection semaphore is closed");
                return Err(HttpError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upload inspection unavailable",
                ));
            }
        };
        let raw_method = parts.method.clone();
        let raw_uri = parts.uri.clone();
        let raw_headers = parts.headers.clone();
        let raw_body = inspected_body.clone();
        let metrics = Arc::clone(&context.metrics);
        let mode = config.limits.upload_inspection;
        let expansion = config.limits.upload_expansion;
        let rejection = match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            metrics
                .upload_inspection_active
                .fetch_add(1, Ordering::Relaxed);
            let _active = UploadInspectionActive(metrics);
            crate::upload::inspect_raw(
                &raw_method,
                &raw_uri,
                &raw_headers,
                raw_body.as_ref(),
                mode,
                expansion,
            )
        })
        .await
        {
            Ok(rejection) => rejection,
            Err(error) => {
                warn!(error = %error, "raw upload inspection task failed");
                return Err(HttpError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upload inspection failed",
                ));
            }
        };
        if let Some(rejection) = rejection {
            crate::observations::reject(crate::console::model::RejectionReason::Upload);
            context
                .metrics
                .upload_rejected
                .fetch_add(1, Ordering::Relaxed);
            debug!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                filename = %rejection.filename,
                declared = rejection.declared.as_deref().unwrap_or("-"),
                kind = rejection.kind.as_str(),
                "request body content rejected"
            );
            return Err(HttpError::new(
                StatusCode::FORBIDDEN,
                "request body carries executable content",
            ));
        }
    }
    if graphql_path
        && let Some(violation) = crate::graphql::inspect(
            parts.uri.query(),
            &parts.headers,
            inspected_body.as_ref(),
            body_truncated,
            crate::graphql::Limits {
                max_depth: config.limits.graphql.max_depth,
                max_fields: config.limits.graphql.max_fields,
                block_introspection: config.limits.graphql.block_introspection,
            },
        )
    {
        context
            .metrics
            .graphql_rejected
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            client = %source.client_ip, peer = %source.peer,
            path = %crate::decoy::log_path(parts.uri.path()),
            ?violation,
            "graphql request rejected"
        );
        return Err(graphql_error(violation));
    }
    if config.limits.jwt.is_active() {
        let jwt_scan_body = if config.limits.jwt.enabled
            || (!body_truncated
                && crate::hardening::complete_body_is_inspectable(
                    &parts.headers,
                    inspected_body.as_ref(),
                )) {
            inspected_body.as_ref()
        } else {
            b""
        };
        let jwt_origin = crate::jwt::origin_key(config.upstream.authority(), &parts.headers);
        if let Some(reason) = crate::jwt::violation_in_request_with_observer(
            &parts.headers,
            parts.uri.query(),
            jwt_scan_body,
            &config.limits.jwt,
            Some((&context.jwt_observer, &jwt_origin)),
        ) {
            warn!(
                event = "request.rejected",
                client = %source.client_ip,
                peer = %source.peer,
                method = %parts.method,
                path = %crate::decoy::log_path(parts.uri.path()),
                category = "jwt",
                reason = %reason,
                "jwt rejected by policy"
            );
            taint_session_from_parts(context, source, &parts, config, true);
            observe_probing_and_under_fire(
                context,
                source,
                config,
                &parts,
                inspected_body.as_ref(),
                "jwt",
                jwt_probe_rule_key(&reason),
            );
            return Err(
                HttpError::new(StatusCode::FORBIDDEN, "jwt policy violation")
                    .with_reason(crate::console::model::RejectionReason::Jwt),
            );
        }
    }
    let view = RequestView::with_body_decoding(
        &parts.method,
        &parts.uri,
        &parts.headers,
        inspected_body.as_ref(),
        source.client_ip,
        (body_rules && !body_rules_exempt)
            || config.limits.hardening.ssrf.enabled
            || (config.limits.hardening.sql_concat
                && !body_rules_exempt
                && !body_truncated
                && crate::hardening::complete_body_is_inspectable(
                    &parts.headers,
                    inspected_body.as_ref(),
                )),
    )
    .with_body_truncated(body_truncated)
    .with_body_rules_exempt(body_rules_exempt)
    .with_country(config.geoip.lookup(source.client_ip));
    if let Some(charset) = &view.body_uninspectable_xml {
        warn!(
            client = %source.client_ip, peer = %source.peer,
            charset = %charset,
            path = %crate::decoy::log_path(parts.uri.path()),
            "decoded request body XML encoding cannot be inspected; rejecting"
        );
        return Err(HttpError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported request body charset",
        ));
    }
    if !view.body_forms_complete {
        context
            .metrics
            .request_body_rejected
            .fetch_add(1, Ordering::Relaxed);
        warn!(
            client = %source.client_ip, peer = %source.peer,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request body has ambiguous or oversized decoded forms; rejecting"
        );
        return Err(HttpError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body forms exceed the inspection limit",
        ));
    }
    if let Some(violation) = crate::hardening::inspect(&view, &config.limits.hardening) {
        crate::observations::reject(crate::console::model::RejectionReason::Hardening);
        debug!(
            client = %source.client_ip, peer = %source.peer,
            path = %crate::decoy::log_path(parts.uri.path()),
            reason = violation.reason(),
            "request hardening rejected"
        );
        return Err(HttpError::new(violation.status(), violation.reason()));
    }
    if config.decoys.observation.body
        && let Some(observation) = &decoy_observation
    {
        observation.body(
            inspected_body.as_ref(),
            &parts.headers,
            body_decoded_available,
            body_truncated,
        );
    }
    if config.decoys.block_occurrence
        && !config.is_content_route(&parts.method, &parts.uri)
        && let Some(observation) = &decoy_observation
        && observation.occurrence_block()
    {
        observation.mark_occurrence_blocked();
        context
            .metrics
            .decoys
            .occurrence_blocked
            .fetch_add(1, Ordering::Relaxed);
        crate::observations::reject(crate::console::model::RejectionReason::Decoy);
        return Ok(crate::decoy::occurrence_block_response(
            &config.decoys,
            parts.method == http::Method::HEAD,
        ));
    }
    drop(decoy_observation);
    let rule_work = if body_rules && !body_rules_exempt {
        view.match_body
            .len()
            .saturating_add(view.body_forms.iter().map(String::len).sum())
    } else {
        0
    };
    let _rule_permit = if rule_work >= RULE_EVALUATION_PERMIT_BYTES {
        let Ok(permit) = Arc::clone(&context.rule_slots).try_acquire_owned() else {
            context.record_overloaded();
            warn!(
                client = %source.client_ip, peer = %source.peer,
                path = %crate::decoy::log_path(parts.uri.path()),
                "request rule evaluation capacity exhausted"
            );
            return Err(HttpError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "request rule evaluation capacity exhausted",
            ));
        };
        Some(permit)
    } else {
        None
    };
    let outcome = eval::evaluate(config, &view, Some(context.protection.as_ref()));
    drop(_rule_permit);

    if let Some(allowed) = &outcome.allowed {
        crate::observations::rule_match(crate::console::model::Phase::Request, false);
        crate::observations::dimension_match(
            crate::console::model::Phase::Request,
            &allowed.category,
            &allowed.rule,
            crate::config::Action::Allow,
        );
    }
    if !outcome.logs.is_empty() || !outcome.detections.is_empty() {
        context.metrics.logged.fetch_add(1, Ordering::Relaxed);
    }

    for record in &outcome.logs {
        crate::observations::rule_match(crate::console::model::Phase::Request, true);
        crate::observations::dimension_match(
            crate::console::model::Phase::Request,
            &record.category,
            &record.rule,
            crate::config::Action::Log,
        );
        crate::observations::rule_detail(
            crate::console::model::Phase::Request,
            &record.category,
            &record.rule,
            crate::console::model::Disposition::Log,
        );
        info!(
            category = %record.category,
            rule = %record.rule,
            action = record.action.as_str(),
            client = %source.client_ip, peer = %source.peer,
            method = %parts.method,
            path = %crate::decoy::log_path(parts.uri.path()),
            "rule matched"
        );
    }

    if !outcome.detections.is_empty() {
        context.metrics.detected.fetch_add(1, Ordering::Relaxed);
    }

    for record in &outcome.detections {
        crate::observations::rule_match(crate::console::model::Phase::Request, true);
        crate::observations::dimension_match(
            crate::console::model::Phase::Request,
            &record.category,
            &record.rule,
            crate::config::Action::Log,
        );
        crate::observations::rule_detail(
            crate::console::model::Phase::Request,
            &record.category,
            &record.rule,
            crate::console::model::Disposition::Observe,
        );
        info!(
            event = "request.detected",
            category = %record.category,
            rule = %record.rule,
            action = record.action.as_str(),
            enforced = false,
            rate_limited = record.rate_limited,
            client = %source.client_ip, peer = %source.peer,
            method = %parts.method,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request would be blocked (detection-only mode)"
        );
    }

    if outcome.blocked.is_none()
        && let Some(detected) = outcome
            .detections
            .iter()
            .find(|record| !record.rate_limited)
    {
        record_sequence_with_coupling(
            context,
            source,
            config,
            Some(&parts),
            SequenceKind::RuleBlock,
            parts.uri.path(),
            Some(detected.category.as_str()),
        );
        observe_probing_and_under_fire(
            context,
            source,
            config,
            &parts,
            inspected_body.as_ref(),
            &detected.category,
            &detected.rule,
        );
    }

    if let Some(blocked) = &outcome.blocked {
        crate::observations::rule_match(crate::console::model::Phase::Request, false);
        crate::observations::dimension_match(
            crate::console::model::Phase::Request,
            &blocked.category,
            &blocked.rule,
            crate::config::Action::Block,
        );
        crate::observations::reject_rule(
            if blocked.rate_limited {
                crate::console::model::RejectionReason::RateLimit
            } else {
                crate::console::model::RejectionReason::Rule
            },
            &blocked.category,
            &blocked.rule,
        );
        context.metrics.blocked.fetch_add(1, Ordering::Relaxed);
        if blocked.rate_limited {
            context.metrics.rule_limited.fetch_add(1, Ordering::Relaxed);
        }
        info!(
            category = %blocked.category,
            rule = %blocked.rule,
            action = "BLOCK",
            status = blocked.response.status,
            rate_limited = blocked.rate_limited,
            client = %source.client_ip, peer = %source.peer,
            method = %parts.method,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request blocked"
        );
        let seq_outcome = record_sequence_with_coupling(
            context,
            source,
            config,
            Some(&parts),
            SequenceKind::RuleBlock,
            parts.uri.path(),
            Some(blocked.category.as_str()),
        );
        if crate::decoy::active(config) {
            context.protection.penalize_decoy_gravity(
                source.client_ip,
                &config.protection,
                &config.decoys.coupling,
            );
        }
        if seq_outcome.decoy_origin_blocks > 0 {
            taint_session_from_parts(context, source, &parts, config, true);
        }
        if !blocked.rate_limited {
            let probing_blocks = observe_probing_and_under_fire(
                context,
                source,
                config,
                &parts,
                inspected_body.as_ref(),
                &blocked.category,
                &blocked.rule,
            );
            if let Some(degraded) = crate::decoy::degraded_block_response(
                &parts,
                config,
                source,
                seq_outcome.decoy_origin_blocks,
                probing_blocks,
            ) {
                crate::decoy::metrics::bump(
                    &context.metrics.decoys.coupling
                        [crate::decoy::metrics::COUPLING_ORACLE_DEGRADED],
                );
                info!(
                    event = "decoy.oracle_degraded",
                    client = %source.client_ip, peer = %source.peer,
                    method = %parts.method,
                    path = %crate::decoy::log_path(parts.uri.path()),
                    origin_blocks = seq_outcome.decoy_origin_blocks.max(probing_blocks),
                    mode = config.decoys.coupling.oracle_degradation.mode.as_str(),
                    status = degraded.status().as_u16(),
                    "replaced WAF block with degraded decoy oracle response"
                );
                return Ok(degraded);
            }
        }
        let response = forward::block_response_with_stealth(
            &blocked.response,
            accepts_html,
            stealth_error_page(context, config, source),
        );
        if let Some(ghost) = crate::decoy::ghost(
            &parts,
            payload.prefix.as_ref(),
            config,
            source,
            &context.metrics,
            &context.protection,
            response.status(),
            true,
            None,
            false,
        ) {
            if let Some(event) = ghost.engagement {
                apply_decoy_coupling(context, config, source, Some(&parts), event);
            }
            return Ok(ghost.response);
        }
        return Ok(response);
    }

    // A matching ALLOW rule explicitly trusts the request, including a body
    // that was too large for complete inspection. Without one, an oversized
    // body is rejected rather than forwarded with an uninspected remainder.
    if config.limits.body_inspection == BodyInspection::Strict
        && (inspect_body || inspect_uploads)
        && body_truncated
        && outcome.allowed.is_none()
    {
        context
            .metrics
            .request_body_rejected
            .fetch_add(1, Ordering::Relaxed);
        debug!(
            client = %source.client_ip, peer = %source.peer,
            limit = config.limits.max_body_bytes,
            path = %crate::decoy::log_path(parts.uri.path()),
            "request body exceeds the inspection limit; rejecting"
        );
        return Err(HttpError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds the inspection limit",
        ));
    }

    drop(view);
    // Request-phase decoding and body forms are gone. Drop the decompressed
    // buffer too unless a response rule inspects the request body, and shrink
    // the reservation to the buffers that actually stay alive across the
    // upstream exchange.
    let ghost_body = if ghost_mcp {
        let src = if body_was_decoded {
            &inspected_body
        } else {
            &payload.prefix
        };
        let bound = src.len().min(crate::decoy::MAX_MCP_BODY_BYTES + 1);
        src.slice(..bound)
    } else {
        Bytes::new()
    };
    let keep_inspected_body =
        config.has_response_rules() && config.response_targets_request_body() && !body_rules_exempt;
    if !keep_inspected_body {
        inspected_body = Bytes::new();
    }
    let decoded_body_bytes = if keep_inspected_body && body_was_decoded {
        inspected_body.len()
    } else {
        0
    };
    let pending_bytes: usize = payload
        .pending
        .iter()
        .filter_map(|frame| frame.data_ref())
        .map(Bytes::len)
        .sum();
    inspection.shrink_to(
        payload
            .prefix
            .len()
            .saturating_add(pending_bytes)
            .saturating_add(decoded_body_bytes),
    );
    // The request context retains its prefix across the upstream exchange.
    // Share the reservation with the outbound body, which can also outlive an
    // early upstream response while the client connection finishes sending it.
    let inspection = Arc::new(inspection);

    if let Some(upgrade) = upgrade {
        if payload.rest.is_some() {
            return Err(HttpError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "upgrade request body too large",
            ));
        }
        let result = websocket::forward_handshake(
            config,
            context.config(),
            context.config_snapshot(),
            context.inspection_budget(),
            context.protection_state(),
            context.admin_access_state(),
            Arc::clone(&context.metrics),
            Arc::clone(&context.jwt_observer),
            &parts,
            full_body(with_bytes_guard(
                payload.prefix.clone(),
                Arc::clone(&inspection),
            )),
            context.scheme,
            source,
            upgrade,
        )
        .await;
        if let Err(err) = &result {
            record_upstream_error(context, err);
        }
        return match result? {
            websocket::Handshake::Upgraded(response) => Ok(response),
            websocket::Handshake::Response(response) => {
                record_behavior(context, source, &parts, response.status(), config, false);
                record_session_response(context, source, &parts, response.headers(), config);
                let email_action = email_dlp_action(context, config, source, &parts);
                let user_directory_action =
                    user_directory_dlp_action(context, config, source, &parts);
                let need_dlp = need_response_dlp(
                    config,
                    parts.uri.path(),
                    response.headers(),
                    email_action,
                    user_directory_action,
                );
                let semantic_candidate = crate::decoy::semantic_not_found_candidate(
                    config,
                    source,
                    &parts,
                    response.status(),
                    response.headers(),
                    Some(&context.admin_access),
                );
                if !config.has_response_rules() && !php_profile && !need_dlp && !semantic_candidate
                {
                    if config.limits.jwt.algorithm_confusion && response.status().is_success() {
                        let origin =
                            crate::jwt::origin_key(config.upstream.authority(), &parts.headers);
                        context.jwt_observer.observe_response(
                            &origin,
                            response.status(),
                            &parts.headers,
                            parts.uri.query(),
                            inspected_body.as_ref(),
                            response.headers(),
                            b"",
                        );
                    }
                    let (parts, body) = response.into_parts();
                    let body = PrefixBody::new(Bytes::new(), Vec::new(), body).boxed();
                    let body = if crate::proxy::response::is_event_stream(&parts.headers) {
                        body
                    } else {
                        crate::proxy::DeadlineBody::new(body, config.timeouts.response_body).boxed()
                    };
                    return Ok(Response::from_parts(parts, body));
                }
                let skip_response_body = crate::proxy::response::should_skip_body_buffering(
                    response.status(),
                    parts.uri.path(),
                    response.headers(),
                );
                let Some(response_inspection) = context.reserve_response_inspection_for(
                    config,
                    source.client_ip,
                    !skip_response_body
                        && (need_dlp || config.has_response_body_rules() || semantic_candidate),
                ) else {
                    context.record_overloaded();
                    return Err(inspection_capacity_error());
                };
                let inspected = crate::proxy::response::inspect(
                    config,
                    &context.metrics,
                    &context.protection,
                    &context.upload_slots,
                    &context.jwt_observer,
                    &parts,
                    crate::proxy::response::InspectedRequest {
                        body: inspected_body.as_ref(),
                        truncated: body_truncated,
                    },
                    source,
                    response,
                    response_inspection,
                    stealth_error_page(context, config, source),
                    email_action,
                    user_directory_action,
                    Some(&context.admin_access),
                )
                .await?;
                let response = apply_response_block_coupling(
                    context,
                    config,
                    source,
                    &parts,
                    inspected_body.as_ref(),
                    inspected,
                );
                let semantic_not_found = response
                    .extensions()
                    .get::<crate::proxy::response::SemanticNotFound>()
                    .is_some();
                if semantic_not_found
                    && !crate::decoy::is_local(&response)
                    && let Some(ghost) = crate::decoy::ghost(
                        &parts,
                        ghost_body.as_ref(),
                        config,
                        source,
                        &context.metrics,
                        &context.protection,
                        response.status(),
                        false,
                        response
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|value| value.to_str().ok()),
                        true,
                    )
                {
                    return Ok(ghost.response);
                }
                let (resp_parts, resp_body) = response.into_parts();
                let resp_body = if crate::proxy::response::is_event_stream(&resp_parts.headers) {
                    resp_body
                } else {
                    crate::proxy::DeadlineBody::new(resp_body, config.timeouts.response_body)
                        .boxed()
                };
                Ok(Response::from_parts(resp_parts, resp_body))
            }
        };
    }

    let (outbound_body, exchange_timeout) = match payload.rest {
        Some(rest) => {
            let body = PrefixBody::new(payload.prefix.clone(), payload.pending, rest)
                .with_guard(Arc::clone(&inspection))
                .boxed();
            (body, config.timeouts.body_read)
        }
        None if !payload.pending.is_empty() => (
            PrefixBody::new(
                payload.prefix.clone(),
                payload.pending,
                full_body(Bytes::new()),
            )
            .with_guard(Arc::clone(&inspection))
            .boxed(),
            config.timeouts.upstream_response,
        ),
        None => (
            full_body(with_bytes_guard(
                payload.prefix.clone(),
                Arc::clone(&inspection),
            )),
            config.timeouts.upstream_response,
        ),
    };

    let client = context.client_for(config);
    let result = forward::forward_request(
        &client,
        config,
        &parts,
        outbound_body,
        source,
        context.scheme,
        exchange_timeout,
    )
    .await;
    if let Err(err) = &result {
        record_upstream_error(context, err);
    }
    let response = result?;
    if config.decoys.enabled
        || (config.protection.enabled
            && config.protection.behavior.enabled
            && config.protection.behavior.enumeration.enabled
            && config.protection.behavior.enumeration.detect_spa_soft_404)
    {
        config.decoys.runtime.observe_origin_response_headers(
            response.status(),
            parts.uri.path(),
            response.headers(),
        );
    }
    let upstream_status_code = response.status();
    let semantic_candidate = crate::decoy::semantic_not_found_candidate(
        config,
        source,
        &parts,
        upstream_status_code,
        response.headers(),
        Some(&context.admin_access),
    );
    let email_action = email_dlp_action(context, config, source, &parts);
    let user_directory_action = user_directory_dlp_action(context, config, source, &parts);
    let need_dlp = need_response_dlp(
        config,
        parts.uri.path(),
        response.headers(),
        email_action,
        user_directory_action,
    );

    if !config.has_response_rules() && !php_profile && !need_dlp && !semantic_candidate {
        let upstream_ct = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        if !crate::decoy::is_local(&response)
            && let Some(ghost) = crate::decoy::ghost(
                &parts,
                ghost_body.as_ref(),
                config,
                source,
                &context.metrics,
                &context.protection,
                upstream_status_code,
                false,
                upstream_ct,
                false,
            )
        {
            // Ghost-root `/mcp` absorbs valid MCP turns locally without counting
            // the origin's 404 as an `UpstreamNotFound` sequence dimension;
            // non-MCP ghost lures still feed 404 enumeration but discard the
            // unused upstream 404 response headers (`Set-Cookie`).
            if !ghost_mcp {
                crate::observations::upstream_status(upstream_status_code.as_u16());
                record_behavior(context, source, &parts, upstream_status_code, config, false);
            }
            if let Some(event) = ghost.engagement {
                apply_decoy_coupling(context, config, source, Some(&parts), event);
            }
            return Ok(ghost.response);
        }
        crate::observations::upstream_status(upstream_status_code.as_u16());
        let is_uncompressed_html_200 = upstream_status_code == StatusCode::OK
            && !crate::decoy::is_local(&response)
            && !response.headers().contains_key(CONTENT_ENCODING)
            && response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| {
                    let media = ct.split(';').next().unwrap_or("").trim();
                    media.eq_ignore_ascii_case("text/html")
                        || media.eq_ignore_ascii_case("application/xhtml+xml")
                });
        let observe_html_stack_or_shell = is_uncompressed_html_200
            && (config.decoys.enabled
                || (config.protection.enabled
                    && config.protection.behavior.enabled
                    && config.protection.behavior.enumeration.enabled
                    && config.protection.behavior.enumeration.detect_spa_soft_404));
        let defer_spa_behavior = observe_html_stack_or_shell
            && config.protection.enabled
            && config.protection.behavior.enabled
            && config.protection.behavior.enumeration.enabled
            && config.protection.behavior.enumeration.detect_spa_soft_404
            && matches!(parts.method, http::Method::GET | http::Method::HEAD)
            && config.decoys.runtime.has_spa_shell()
            && parts.uri.path() != "/"
            && !parts.uri.path().eq_ignore_ascii_case("/index.html");
        if !defer_spa_behavior {
            record_behavior(context, source, &parts, upstream_status_code, config, false);
        }
        record_session_response(context, source, &parts, response.headers(), config);
        let tap_jwt = if config.limits.jwt.algorithm_confusion
            && !crate::decoy::is_local(&response)
            && upstream_status_code.is_success()
        {
            let origin = crate::jwt::origin_key(config.upstream.authority(), &parts.headers);
            context.jwt_observer.observe_response(
                &origin,
                upstream_status_code,
                &parts.headers,
                parts.uri.query(),
                inspected_body.as_ref(),
                response.headers(),
                b"",
            );
            crate::jwt::should_tap_response_body_for_observation(
                upstream_status_code,
                response.headers(),
            )
            .then(|| {
                let reflected = crate::jwt::collect_request_tokens_for_reflection(
                    &parts.headers,
                    parts.uri.query(),
                    inspected_body.as_ref(),
                );
                (Arc::clone(&context.jwt_observer), origin, reflected)
            })
        } else {
            None
        };
        let (resp_parts, body) = response.into_parts();
        let is_sse = crate::proxy::response::is_event_stream(&resp_parts.headers);
        let mut inner: ProxyBody = if let Some((observer, origin, reflected)) = tap_jwt {
            JwtObserveBody::new(
                PrefixBody::new(Bytes::new(), Vec::new(), body).boxed(),
                observer,
                origin,
                reflected,
            )
            .boxed()
        } else {
            PrefixBody::new(Bytes::new(), Vec::new(), body).boxed()
        };
        if observe_html_stack_or_shell {
            let deferred = defer_spa_behavior.then(|| DeferredSpaBehavior {
                context: context.clone(),
                config: Arc::clone(config),
                source,
                method: parts.method.clone(),
                path: parts.uri.path().to_owned(),
                req_headers: parts.headers.clone(),
            });
            inner = OriginHtmlObserveBody::new(
                inner,
                Arc::clone(&config.decoys.runtime),
                resp_parts.status,
                parts.uri.path().to_owned(),
                resp_parts.headers.clone(),
                deferred,
            )
            .boxed();
        }
        let body = if is_sse {
            inner
        } else {
            crate::proxy::DeadlineBody::new(inner, config.timeouts.response_body).boxed()
        };
        return Ok(Response::from_parts(resp_parts, body));
    }

    let skip_response_body = crate::proxy::response::should_skip_body_buffering(
        response.status(),
        parts.uri.path(),
        response.headers(),
    );
    let Some(response_inspection) = context.reserve_response_inspection_for(
        config,
        source.client_ip,
        !skip_response_body && (need_dlp || config.has_response_body_rules() || semantic_candidate),
    ) else {
        context.record_overloaded();
        return Err(inspection_capacity_error());
    };
    let response = crate::proxy::response::inspect(
        config,
        &context.metrics,
        &context.protection,
        &context.upload_slots,
        &context.jwt_observer,
        &parts,
        crate::proxy::response::InspectedRequest {
            body: inspected_body.as_ref(),
            truncated: body_truncated,
        },
        source,
        response,
        response_inspection,
        stealth_error_page(context, config, source),
        email_action,
        user_directory_action,
        Some(&context.admin_access),
    )
    .await?;
    let response = apply_response_block_coupling(
        context,
        config,
        source,
        &parts,
        inspected_body.as_ref(),
        response,
    );
    let (resp_parts, resp_body) = response.into_parts();
    let resp_body = if crate::proxy::response::is_event_stream(&resp_parts.headers) {
        resp_body
    } else {
        crate::proxy::DeadlineBody::new(resp_body, config.timeouts.response_body).boxed()
    };
    let response = Response::from_parts(resp_parts, resp_body);
    let rule_generated = response
        .extensions()
        .get::<crate::proxy::response::RuleGenerated>()
        .is_some();
    let spa_soft_404 = response
        .extensions()
        .get::<crate::proxy::response::SpaSoft404>()
        .is_some();
    let semantic_not_found = response
        .extensions()
        .get::<crate::proxy::response::SemanticNotFound>()
        .is_some();
    let upstream_ct = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !crate::decoy::is_local(&response)
        && let Some(ghost) = crate::decoy::ghost(
            &parts,
            ghost_body.as_ref(),
            config,
            source,
            &context.metrics,
            &context.protection,
            response.status(),
            rule_generated,
            upstream_ct,
            semantic_not_found,
        )
    {
        if !(ghost_mcp && !rule_generated) {
            crate::observations::upstream_status(upstream_status_code.as_u16());
            record_behavior(
                context,
                source,
                &parts,
                upstream_status_code,
                config,
                spa_soft_404,
            );
        }
        if let Some(event) = ghost.engagement {
            apply_decoy_coupling(context, config, source, Some(&parts), event);
        }
        return Ok(ghost.response);
    }
    crate::observations::upstream_status(upstream_status_code.as_u16());
    record_behavior(
        context,
        source,
        &parts,
        upstream_status_code,
        config,
        spa_soft_404,
    );
    record_session_response(context, source, &parts, response.headers(), config);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::Full;

    #[test]
    fn upload_inspection_concurrency_is_bounded() {
        assert!((1..=32).contains(&upload_inspection_concurrency()));
    }

    #[test]
    fn rule_evaluation_concurrency_is_bounded() {
        assert!((1..=32).contains(&rule_evaluation_concurrency()));
    }

    #[tokio::test]
    async fn dual_stack_listener_accepts_ipv4() {
        let listener = match bind_dual_stack_tcp_std(0).and_then(TcpListener::from_std) {
            Ok(listener) => listener,
            Err(_) => return,
        };
        let port = listener.local_addr().expect("local address").port();
        let connect = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .expect("IPv4 connect timed out")
            .expect("connect IPv4 client")
        });
        let accepted = listener.accept().await.expect("accept IPv4 client");
        let stream = connect.await.expect("join");
        drop((accepted, stream));
    }

    fn head_config() -> CompiledConfig {
        crate::config::parse(
            "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
categories: []
",
        )
        .expect("config")
    }

    fn head_parts(method: http::Method, uri: &str) -> http::request::Parts {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(HOST, "example.test")
            .body(())
            .expect("request")
            .into_parts()
            .0
    }

    #[test]
    fn transfer_encoding_on_a_safe_method_is_rejected() {
        let config = head_config();
        for method in [http::Method::GET, http::Method::HEAD] {
            let mut parts = head_parts(method, "/");
            parts
                .headers
                .insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
            let error = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("safe method with Transfer-Encoding must be rejected"));
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn a_missing_host_is_rejected_before_rule_evaluation() {
        let config = head_config();
        let request = Request::builder()
            .method("GET")
            .uri("/nohost")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        let error =
            request_head_error(&config, &parts).expect("a Host-less request must be rejected");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.message, "missing Host header");
    }

    #[test]
    fn authority_form_request_targets_are_rejected() {
        let config = head_config();
        // What hyper's HTTP/1 parser and h3 (without :path/:scheme) produce: an
        // authority with no path. Forwarding would substitute `/`, so the
        // origin would serve a path no path condition inspected.
        for target in ["example.test:80", "127.0.0.1:8080"] {
            let parts = head_parts(http::Method::GET, target);
            assert!(
                parts.uri.path().is_empty() || !parts.uri.path().starts_with('/'),
                "the parsed form of {target} must be non-origin-form"
            );
            let err = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("{target} must be rejected"));
            assert_eq!(err.status, StatusCode::BAD_REQUEST, "{target}");
        }
    }

    #[test]
    fn origin_and_absolute_form_targets_pass_head_validation() {
        let config = head_config();
        for target in [
            "/",
            "/admin?x=1",
            "http://example.test/",
            "http://example.test",
        ] {
            let parts = head_parts(http::Method::GET, target);
            assert!(
                request_head_error(&config, &parts).is_none(),
                "{target} must pass head validation"
            );
        }
    }

    #[test]
    fn host_userinfo_is_rejected_on_every_carrier() {
        let config = head_config();
        for host in ["trusted.test@evil.test", "trusted.test@evil.test:8443"] {
            let mut parts = head_parts(http::Method::GET, "/");
            parts
                .headers
                .insert(HOST, HeaderValue::from_str(host).expect("host"));
            let err = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("Host `{host}` must be rejected"));
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }

        // The `http` crate reports `evil.test` as the host of this authority,
        // so the absolute-form/`Host` agreement check passes on its own.
        let mut parts = head_parts(http::Method::GET, "http://trusted.test@evil.test/");
        parts
            .headers
            .insert(HOST, HeaderValue::from_static("evil.test"));
        let err = request_head_error(&config, &parts).expect("userinfo authority must be rejected");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let mut parts = head_parts(http::Method::GET, "/");
        parts
            .headers
            .insert(HOST, HeaderValue::from_static("example.test"));
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn overlong_method_is_rejected() {
        let config = head_config();
        for length in [MAX_METHOD_BYTES, MAX_METHOD_BYTES + 1] {
            let name = vec![b'X'; length];
            let method = http::Method::from_bytes(&name).expect("custom method");
            let parts = head_parts(method, "/");
            let result = request_head_error(&config, &parts);
            if length > MAX_METHOD_BYTES {
                let err = result.expect("an overlong method must be rejected");
                assert_eq!(err.status, StatusCode::BAD_REQUEST);
            } else {
                assert!(result.is_none(), "a {length}-byte method must pass");
            }
        }
    }

    #[test]
    fn only_the_continue_expectation_is_accepted() {
        let config = head_config();
        for (value, accepted) in [
            ("100-continue", true),
            ("100-Continue", true),
            (" 100-continue ", true),
            ("100-continue, 100-continue", false),
            ("something-else", false),
        ] {
            let mut parts = head_parts(http::Method::POST, "/");
            parts
                .headers
                .insert(EXPECT, HeaderValue::from_str(value).expect("expect"));
            let result = request_head_error(&config, &parts);
            if accepted {
                assert!(result.is_none(), "`{value}` must be accepted");
            } else {
                let err = result.unwrap_or_else(|| panic!("`{value}` must be rejected"));
                assert_eq!(err.status, StatusCode::EXPECTATION_FAILED);
            }
        }

        let mut parts = head_parts(http::Method::POST, "/");
        parts
            .headers
            .append(EXPECT, HeaderValue::from_static("100-continue"));
        parts
            .headers
            .append(EXPECT, HeaderValue::from_static("100-continue"));
        let err = request_head_error(&config, &parts).expect("duplicate Expect must be rejected");
        assert_eq!(err.status, StatusCode::EXPECTATION_FAILED);
    }

    #[test]
    fn asterisk_form_is_allowed_only_for_options() {
        let config = head_config();
        let options = head_parts(http::Method::OPTIONS, "*");
        assert_eq!(options.uri.path(), "*");
        assert!(request_head_error(&config, &options).is_none());
        for method in [http::Method::GET, http::Method::POST, http::Method::HEAD] {
            let parts = head_parts(method.clone(), "*");
            let err = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("{method} * must be rejected"));
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }
    }

    struct PendingBody;

    impl Body for PendingBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Pending
        }
    }

    async fn connected_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect client");
        let (server, _) = listener.accept().await.expect("accept");
        (client, server)
    }

    #[tokio::test]
    async fn detects_a_split_http2_preface_and_returns_its_bytes() {
        let (mut client, mut server) = connected_pair().await;
        let (first, rest) = H2_PREFACE.split_at(3);
        client.write_all(first).await.expect("write first half");
        let detect =
            tokio::spawn(async move { detect_protocol(&mut server, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.write_all(rest).await.expect("write second half");

        let (protocol, prefix) = detect.await.expect("detect task").expect("detected");
        assert_eq!(protocol, Protocol::Http2);
        assert_eq!(prefix, H2_PREFACE);
    }

    #[tokio::test]
    async fn a_partial_preface_stops_at_the_deadline_without_spinning() {
        let (mut client, mut server) = connected_pair().await;
        client.write_all(b"P").await.expect("write partial preface");

        let start = std::time::Instant::now();
        let detected = detect_protocol(&mut server, Duration::from_millis(100)).await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "detection must be bounded by the deadline"
        );
        assert!(matches!(detected, Some((Protocol::Http1, _))));
    }

    #[tokio::test]
    async fn an_http1_request_is_classified_immediately() {
        let (mut client, mut server) = connected_pair().await;
        client
            .write_all(b"GET / HTTP/1.1\r\nhost: test\r\n\r\n")
            .await
            .expect("write request");
        let (protocol, prefix) = detect_protocol(&mut server, Duration::from_secs(5))
            .await
            .expect("detected");
        assert_eq!(protocol, Protocol::Http1);
        assert!(prefix.starts_with(b"GET /"));
    }

    struct StalledWriter;

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_accepting_writes_is_disconnected() {
        let mut io = WriteIdleIo::new(StalledWriter, Duration::from_secs(60));
        let write = tokio::io::AsyncWriteExt::write(&mut io, b"response");
        let result = tokio::time::timeout(Duration::from_secs(120), write)
            .await
            .expect("the write must be bounded");
        assert!(result.is_err(), "a stalled client must be dropped");
    }

    #[tokio::test(start_paused = true)]
    async fn writes_that_make_progress_are_not_timed_out() {
        let mut io = WriteIdleIo::new(tokio::io::sink(), Duration::from_secs(5));
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(3)).await;
            tokio::io::AsyncWriteExt::write_all(&mut io, b"x")
                .await
                .expect("write");
        }
    }

    #[test]
    fn duplicate_content_type_is_rejected_before_body_reads() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        let request = Request::builder()
            .method("POST")
            .uri("/upload")
            .header(HOST, "example.test")
            .header("content-type", "text/plain")
            .header("content-type", "application/json")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        let error = request_head_error(&config, &parts).expect("duplicate content-type");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(error.message, "duplicate Content-Type header");
    }

    #[test]
    fn malformed_content_length_header_is_rejected() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        for bad in [
            "",
            "5, 5",
            "+5",
            "-1",
            "5a",
            " 5",
            "5 ",
            "99999999999999999999999",
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/submit")
                .header(HOST, "example.test")
                .header(CONTENT_LENGTH, bad)
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            let error = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("Content-Length {bad:?} must be rejected"));
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.message, "malformed Content-Length header");
        }

        let valid = Request::builder()
            .method("POST")
            .uri("/submit")
            .header(HOST, "example.test")
            .header(CONTENT_LENGTH, "123")
            .body(())
            .expect("request");
        let (parts, ()) = valid.into_parts();
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn connection_named_end_to_end_headers_are_rejected() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        for name in [
            "content-encoding",
            "content-type",
            "cookie",
            "authorization",
        ] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, "example.test")
                .header("connection", name)
                .header(name, "value")
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            let error = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("{name} must be rejected"));
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.message, "Connection header names an end-to-end field");
        }

        let request = Request::builder()
            .uri("/")
            .header(HOST, "example.test")
            .header("connection", "keep-alive, Upgrade")
            .header("upgrade", "websocket")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn dotted_header_names_are_rejected() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        for name in ["x.authenticated.user", "x.forwarded.for", "x.real.ip"] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, "example.test")
                .header(name, "administrator")
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            let error = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("{name} must be rejected"));
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.message, "ambiguous request header name");
        }

        let request = Request::builder()
            .uri("/")
            .header(HOST, "example.test")
            .header("x-authenticated-user", "administrator")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn underscore_aliases_of_trusted_headers_are_rejected() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        for name in [
            "remote_user",
            "x_forwarded_for",
            "x_forwarded_host",
            "x_original_url",
            "x_auth_request_user",
            "x_authenticated_user",
            "x_role",
            "x_real_ip",
            "cf_connecting_ip",
        ] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, "example.test")
                .header(name, "administrator")
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            let error = request_head_error(&config, &parts)
                .unwrap_or_else(|| panic!("{name} must be rejected"));
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.message, "ambiguous request header name");
        }

        for name in ["x_custom_trace", "x_trace_id"] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, "example.test")
                .header(name, "trace")
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            assert!(
                request_head_error(&config, &parts).is_none(),
                "{name} must keep passing"
            );
        }

        for name in ["remote-user", "x-forwarded-for", "x-original-url", "x-role"] {
            let request = Request::builder()
                .uri("/")
                .header(HOST, "example.test")
                .header(name, "example")
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            assert!(
                request_head_error(&config, &parts).is_none(),
                "{name} must keep passing"
            );
        }
    }

    #[test]
    fn multipart_boundaries_are_bounded_for_all_multipart_types() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        let long = "a".repeat(71);
        for content_type in [
            format!("multipart/related; boundary={long}"),
            format!("multipart/form-data; boundary={long}"),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/soap")
                .header(HOST, "example.test")
                .header(CONTENT_TYPE, content_type)
                .body(())
                .expect("request");
            let (parts, ()) = request.into_parts();
            let error =
                request_head_error(&config, &parts).expect("long boundary must be rejected");
            assert_eq!(error.status, StatusCode::BAD_REQUEST);
            assert_eq!(error.message, "malformed multipart boundary");
        }

        let request = Request::builder()
            .method("POST")
            .uri("/soap")
            .header(HOST, "example.test")
            .header(CONTENT_TYPE, "multipart/related; boundary=short")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn absolute_form_authority_must_match_host_header() {
        let config =
            crate::config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
                .expect("valid config");
        let request = Request::builder()
            .uri("http://safe.example/admin")
            .header(HOST, "evil.example")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        let error = request_head_error(&config, &parts).expect("mismatch");
        assert_eq!(error.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            error.message,
            "Host header does not match request authority"
        );

        let request = Request::builder()
            .uri("http://safe.example/admin")
            .header(HOST, "safe.example:80")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        assert!(request_head_error(&config, &parts).is_none());
    }

    #[test]
    fn inspection_budget_caps_a_single_source() {
        let budget = Arc::new(InspectionBudget::new());
        let source = "203.0.113.1".parse().expect("source");
        let other = "203.0.113.2".parse().expect("source");
        let first = budget
            .reserve_for(source, SOURCE_INSPECTION_BUDGET_BYTES)
            .expect("source limit fits");
        assert!(budget.reserve_for(source, 1).is_none());
        assert!(budget.reserve_for(other, 1).is_some());
        drop(first);
        assert!(budget.reserve_for(source, 1).is_some());
    }

    #[test]
    fn inspection_budget_uses_the_protection_tracking_key() {
        let config = crate::config::parse(
            "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:1\nprotection: { aggregate_ipv6_prefix: 64 }\ncategories: []\n",
        )
        .expect("config");
        let budget = Arc::new(InspectionBudget::new());
        let first = budget
            .reserve_for_key(
                tracking_key(
                    "2001:db8:aa:bb::1".parse().expect("source"),
                    &config.protection,
                ),
                SOURCE_INSPECTION_BUDGET_BYTES,
            )
            .expect("first reservation");
        assert!(
            budget
                .reserve_for_key(
                    tracking_key(
                        "2001:db8:aa:bb::2".parse().expect("source"),
                        &config.protection,
                    ),
                    1,
                )
                .is_none(),
            "addresses in one aggregated prefix must share the source budget"
        );
        drop(first);
        assert!(
            budget
                .reserve_for_key(
                    tracking_key(
                        "2001:db8:aa:bb::2".parse().expect("source"),
                        &config.protection,
                    ),
                    1,
                )
                .is_some()
        );
    }

    #[test]
    fn inspection_budget_reserves_and_releases_capacity() {
        let budget = Arc::new(InspectionBudget::new());
        let half = INSPECTION_BUDGET_BYTES / 2;
        let first = budget.reserve(half).expect("first half fits");
        let second = budget.reserve(half).expect("second half fits");
        assert!(budget.reserve(1).is_none(), "budget must be exhausted");

        drop(first);
        let extra = budget.reserve(1).expect("space freed");
        assert_eq!(budget.reserved.load(Ordering::Relaxed), half + 1);
        drop(extra);
        drop(second);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn inspection_guard_grows_and_releases_its_reservation() {
        let budget = Arc::new(InspectionBudget::new());
        let mut guard = budget.reserve(64 * 1024).expect("baseline fits");
        let half = INSPECTION_BUDGET_BYTES / 2;
        assert!(guard.grow(half - 64 * 1024));
        assert_eq!(budget.reserved.load(Ordering::Relaxed), half);
        assert!(
            !guard.grow(INSPECTION_BUDGET_BYTES),
            "growth must not exceed the budget"
        );
        assert_eq!(budget.reserved.load(Ordering::Relaxed), half);
        drop(guard);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn outbound_body_keeps_a_shared_inspection_reservation() {
        let budget = Arc::new(InspectionBudget::new());
        let inspection = Arc::new(budget.reserve(INSPECTION_BUDGET_BYTES).expect("fits"));
        let body = full_body(with_bytes_guard(
            Bytes::from_static(b"retained prefix"),
            Arc::clone(&inspection),
        ));

        drop(inspection);
        assert!(
            budget.reserve(1).is_none(),
            "outbound body still owns its prefix"
        );
        drop(body);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn prefix_reservation_follows_emitted_frames_instead_of_the_stream_tail() {
        let budget = Arc::new(InspectionBudget::new());
        let inspection = Arc::new(budget.reserve(INSPECTION_BUDGET_BYTES).expect("fits"));
        let tail = PendingBody.boxed();
        let mut body = PrefixBody::new(
            Bytes::from_static(b"prefix"),
            vec![Frame::data(Bytes::from_static(b"pending"))],
            tail,
        )
        .with_guard(inspection);
        let first = body
            .frame()
            .await
            .expect("prefix frame")
            .expect("prefix")
            .into_data()
            .expect("data");
        let slice = first.slice(..1);
        let second = body
            .frame()
            .await
            .expect("pending frame")
            .expect("pending")
            .into_data()
            .expect("data");
        drop(first);
        drop(second);
        assert!(
            budget.reserve(1).is_none(),
            "an emitted slice still owns the buffer"
        );
        drop(slice);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
        assert!(!body.is_end_stream(), "the streaming tail remains open");
    }

    async fn test_request_status(addr: SocketAddr, path: &str) -> StatusCode {
        let client: hyper_util::client::legacy::Client<
            hyper_util::client::legacy::connect::HttpConnector,
            Full<Bytes>,
        > = hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build_http();
        let request = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://{addr}{path}"))
            .body(Full::new(Bytes::from_static(b"payload")))
            .expect("request");
        let response = tokio::time::timeout(Duration::from_secs(3), client.request(request))
            .await
            .expect("response timeout")
            .expect("response");
        let status = response.status();
        response.into_body().collect().await.expect("body");
        status
    }

    #[tokio::test]
    async fn an_exhausted_inspection_budget_rejects_new_requests() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("upstream");
        let upstream = listener.local_addr().expect("address");
        let upstream_task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.expect("accept");
                tokio::spawn(async move {
                    let service = service_fn(|request: Request<Incoming>| async move {
                        request.into_body().collect().await.expect("request body");
                        Ok::<_, Infallible>(Response::new(full_body("ok")))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let config = Arc::new(Snapshot::new(
            crate::config::parse(&format!(
                "listen: 127.0.0.1:0\nupstream: http://{upstream}\ncategories: []\n"
            ))
            .expect("config"),
        ));
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            config,
            Arc::new(Metrics::new()),
            None,
        )
        .await
        .expect("server");
        let addr = server.local_addr().expect("address");
        let budget = Arc::clone(&server.context.inspection);
        let (shutdown, receiver) = watch::channel(false);
        let server_task = tokio::spawn(server.run(receiver));

        let occupied = budget
            .reserve(INSPECTION_BUDGET_BYTES)
            .expect("exhaust the budget");
        assert_eq!(
            test_request_status(addr, "/probe").await,
            StatusCode::SERVICE_UNAVAILABLE
        );

        drop(occupied);
        assert_eq!(test_request_status(addr, "/probe").await, StatusCode::OK);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);

        shutdown.send(true).expect("shutdown");
        server_task.await.expect("server task");
        upstream_task.abort();
    }

    #[tokio::test]
    async fn decoy_scratch_reservation_is_bounded_and_reclaimable() {
        let config = Arc::new(Snapshot::new(
            crate::config::parse(
                "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
allowed_hosts: [example.test]
protection: { enabled: true }
decoys:
  enabled: true
  sites:
    - name: blog
      origin: https://example.test
      sink: /_decoy/api
      presets: [dotenv]
",
            )
            .expect("config"),
        ));
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            Arc::clone(&config),
            Arc::new(Metrics::new()),
            None,
        )
        .await
        .expect("server");
        let config = config.load();
        let source = ClientSource::direct("203.0.113.1:1234".parse().expect("source"));
        let path = format!("/{}", "a".repeat(8191));
        let request = Request::builder()
            .uri(path)
            .header("host", "example.test")
            .body(())
            .expect("request");
        let (mut parts, ()) = request.into_parts();

        assert!(
            decoy_head(&server.context, &config, source, &mut parts).is_none(),
            "a non-trap path must stay in the body phase"
        );
        assert!(
            parts
                .extensions
                .get::<crate::decoy::Observation>()
                .is_some(),
            "the observation must still be attached for body inspection"
        );
        assert_eq!(
            server.context.inspection.reserved.load(Ordering::Relaxed),
            0,
            "stalled non-owned decoy requests must not hold pre-body scratch budget"
        );

        let guard = request_inspection(&server.context, source, &parts)
            .expect("the body inspection baseline must fit");
        assert_eq!(
            server.context.inspection.reserved.load(Ordering::Relaxed),
            0
        );

        drop(guard);
        drop(parts);
        assert_eq!(
            server.context.inspection.reserved.load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn stalled_request_bodies_do_not_exhaust_the_inspection_budget() {
        let config = Arc::new(Snapshot::new(
            crate::config::parse(
                "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
categories: []
",
            )
            .expect("config"),
        ));
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            Arc::clone(&config),
            Arc::new(Metrics::new()),
            None,
        )
        .await
        .expect("server");
        let budget = server.context.inspection_budget();

        // A request that declares a body and sends nothing buffers nothing, so
        // it must reserve nothing. More stalled requests than the process-wide
        // budget could ever hold at the old 64 KiB baseline (4096) therefore
        // must not make the next reservation fail.
        let mut guards = Vec::new();
        for index in 0..5000u32 {
            let source = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 | index));
            let guard = server
                .context
                .reserve_request_inspection(source)
                .expect("a stalled request must not reserve budget");
            assert_eq!(guard.bytes(), 0, "a stalled request must hold no bytes");
            guards.push(guard);
        }
        assert_eq!(
            budget.reserved.load(Ordering::Relaxed),
            0,
            "stalled requests must not consume the shared budget"
        );

        // An unrelated clean request must still be admitted while they are open.
        assert!(
            server
                .context
                .reserve_request_inspection("203.0.113.9".parse().expect("source"))
                .is_some(),
            "a clean client must keep being admitted"
        );

        drop(guards);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn request_inspection_charges_only_buffered_bytes() {
        let config = Arc::new(Snapshot::new(
            crate::config::parse(
                "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
categories: []
",
            )
            .expect("config"),
        ));
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            Arc::clone(&config),
            Arc::new(Metrics::new()),
            None,
        )
        .await
        .expect("server");
        let budget = server.context.inspection_budget();
        let config = config.load();
        let mut guard = server
            .context
            .reserve_request_inspection("203.0.113.7".parse().expect("source"))
            .expect("reservation");

        assert_eq!(guard.bytes(), 0);
        assert!(grow_request_inspection_raw(&mut guard, &config, 0));
        assert_eq!(guard.bytes(), 0, "an empty prefix holds no bytes");
        assert!(grow_request_inspection_raw(&mut guard, &config, 1024));
        assert_eq!(guard.bytes(), 1024);
        assert!(grow_request_inspection_raw(&mut guard, &config, 8192));
        assert_eq!(guard.bytes(), 8192);
        assert!(
            grow_request_inspection_raw(&mut guard, &config, 4096),
            "growth is monotonic"
        );
        assert_eq!(guard.bytes(), 8192);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 8192);

        drop(guard);
        assert_eq!(budget.reserved.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn response_prefix_keeps_its_inspection_reservation() {
        let config = Arc::new(Snapshot::new(
            crate::config::parse(
                "listen: 127.0.0.1:0
upstream: http://127.0.0.1:1
limits: { max_response_body_bytes: 2 }
categories:
  - name: response-signatures
    phase: response
    action: BLOCK
    rules:
      - name: unmatched
        match: { regex: NEVER, in: [response_body] }
",
            )
            .expect("config"),
        ));
        let server = Server::bind(
            "127.0.0.1:0".parse().expect("listen"),
            Arc::clone(&config),
            Arc::new(Metrics::new()),
            None,
        )
        .await
        .expect("server");
        let config = config.load();
        let budget = Arc::clone(&server.context.inspection);
        let _occupied = budget
            .reserve(INSPECTION_BUDGET_BYTES - MIN_RESPONSE_INSPECTION_RESERVATION)
            .expect("leave response slot");
        let inspection = server
            .context
            .reserve_response_inspection(&config, "203.0.113.1".parse().expect("source"), false)
            .expect("response reservation");
        let (parts, _) = Request::new(()).into_parts();
        let response = crate::proxy::response::inspect(
            &config,
            &server.context.metrics,
            &server.context.protection,
            &server.context.upload_slots,
            &server.context.jwt_observer,
            &parts,
            crate::proxy::response::InspectedRequest {
                body: b"",
                truncated: false,
            },
            ClientSource::direct("127.0.0.1:1234".parse().expect("peer")),
            Response::new(full_body("ok")),
            inspection,
            false,
            crate::proxy::response::ResponseDlpAction::Skip,
            crate::proxy::response::ResponseDlpAction::Skip,
            None,
        )
        .await
        .expect("inspected response");

        assert_eq!(
            budget.reserved.load(Ordering::Relaxed),
            INSPECTION_BUDGET_BYTES - MIN_RESPONSE_INSPECTION_RESERVATION + 2,
            "only the buffered prefix stays reserved after inspection"
        );
        drop(response);
        assert_eq!(
            budget.reserved.load(Ordering::Relaxed),
            INSPECTION_BUDGET_BYTES - MIN_RESPONSE_INSPECTION_RESERVATION
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watchdog_closes_a_connection_without_a_request() {
        let activity = Arc::new(ConnectionActivity::new());
        let watchdog = tokio::spawn(connection_is_idle(
            Arc::clone(&activity),
            Duration::from_secs(10),
            Duration::from_secs(20),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(!watchdog.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        watchdog.await.expect("watchdog task");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watchdog_waits_for_an_active_request() {
        let activity = Arc::new(ConnectionActivity::new());
        let active = activity.start();
        let watchdog = tokio::spawn(connection_is_idle(
            Arc::clone(&activity),
            Duration::from_secs(10),
            Duration::from_secs(20),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(
            !watchdog.is_finished(),
            "active requests must not be closed"
        );
        drop(active);
        tokio::time::advance(Duration::from_secs(20)).await;
        watchdog.await.expect("watchdog task");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watchdog_uses_the_idle_timeout_after_a_request() {
        let activity = Arc::new(ConnectionActivity::new());
        drop(activity.start());
        let watchdog = tokio::spawn(connection_is_idle(
            Arc::clone(&activity),
            Duration::from_secs(10),
            Duration::from_secs(20),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(19)).await;
        assert!(!watchdog.is_finished());
        tokio::time::advance(Duration::from_secs(1)).await;
        watchdog.await.expect("watchdog task");
    }
}
