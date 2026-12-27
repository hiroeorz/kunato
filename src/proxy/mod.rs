pub mod body;
pub mod client;
pub mod forward;
mod h3_limits;
pub mod http3;
pub mod response;
pub mod server;
pub mod tls;
pub mod websocket;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};

pub use body::{BodyExt, BoxBody, Collected, Full};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;

/// A body whose prefix filled the inspection limit exactly may end right
/// there, but `size_hint` reports "unknown" for chunked and HTTP/2 bodies, so
/// the boundary is settled with a one-frame look-ahead: no further data
/// (besides optional trailers) means the whole body fit in the prefix and the
/// body is *not* truncated; another data frame means the remainder was never
/// inspected and the body is truncated. The polled frame is recorded in
/// `pending` so the replay stream (prefix, pending frames, rest) stays intact.
/// A deadline that expires or a read failure leaves completeness unknown,
/// which is labeled truncated.
pub(crate) async fn settle_body_end<B>(
    body: &mut B,
    deadline: Option<tokio::time::Instant>,
    pending: &mut Vec<Frame<Bytes>>,
) -> bool
where
    B: Body<Data = Bytes> + Unpin + Send,
{
    let frame = match deadline {
        Some(deadline) => match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(frame) => frame,
            Err(_) => return true,
        },
        None => body.frame().await,
    };
    match frame {
        None => false,
        Some(Err(_)) => true,
        Some(Ok(frame)) => match frame.into_data() {
            Ok(data) => {
                pending.push(Frame::data(data));
                true
            }
            Err(_) => {
                // Trailers carry no inspected data; the body ends here and the
                // fields are dropped rather than forwarded uninspected.
                false
            }
        },
    }
}

pub fn full_body(data: impl Into<Bytes>) -> ProxyBody {
    Full::new(data.into()).boxed()
}

/// Bounded exponential backoff and log rate-limiting for TCP listener `accept()`
/// loops when the process hits file-descriptor or kernel buffer exhaustion
/// (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`), preventing 100% CPU hot-spins and
/// log flooding while connections remain pending.
pub(crate) struct AcceptBackoff {
    delay: std::time::Duration,
    last_logged: Option<std::time::Instant>,
    suppressed: u64,
}

impl AcceptBackoff {
    const INITIAL_DELAY: std::time::Duration = std::time::Duration::from_millis(10);
    const MAX_DELAY: std::time::Duration = std::time::Duration::from_millis(500);
    const LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

    pub(crate) fn new() -> Self {
        Self {
            delay: Self::INITIAL_DELAY,
            last_logged: None,
            suppressed: 0,
        }
    }

    pub(crate) fn on_success(&mut self) {
        self.delay = Self::INITIAL_DELAY;
        self.suppressed = 0;
    }

    pub(crate) fn is_resource_error(err: &std::io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        )
    }

    /// Record an `accept()` error and return `(optional_sleep, should_log, suppressed_count)`.
    pub(crate) fn on_error(
        &mut self,
        err: &std::io::Error,
    ) -> (Option<std::time::Duration>, bool, u64) {
        let now = std::time::Instant::now();
        let sleep = if Self::is_resource_error(err) {
            let current = self.delay;
            self.delay = self.delay.saturating_mul(2).min(Self::MAX_DELAY);
            Some(current)
        } else {
            None
        };
        let should_log = match self.last_logged {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= Self::LOG_INTERVAL,
        };
        if should_log {
            let suppressed = self.suppressed;
            self.suppressed = 0;
            self.last_logged = Some(now);
            (sleep, true, suppressed)
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            (sleep, false, 0)
        }
    }
}

#[cfg(test)]
mod accept_backoff_tests {
    use super::AcceptBackoff;
    use std::time::Duration;

    #[test]
    fn resource_errors_back_off_exponentially_and_rate_limit_logs() {
        let mut backoff = AcceptBackoff::new();
        let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
        assert!(AcceptBackoff::is_resource_error(&emfile));

        let (sleep1, log1, sup1) = backoff.on_error(&emfile);
        assert_eq!(sleep1, Some(Duration::from_millis(10)));
        assert!(log1);
        assert_eq!(sup1, 0);

        let (sleep2, log2, _) = backoff.on_error(&emfile);
        assert_eq!(sleep2, Some(Duration::from_millis(20)));
        assert!(!log2);

        backoff.on_success();
        let (sleep3, _, _) = backoff.on_error(&emfile);
        assert_eq!(sleep3, Some(Duration::from_millis(10)));

        let aborted = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
        assert!(!AcceptBackoff::is_resource_error(&aborted));
        let (sleep_other, _, _) = backoff.on_error(&aborted);
        assert_eq!(sleep_other, None);
    }
}

/// Wraps a streaming response body with a total elapsed deadline
/// (`timeouts.response_body`) so a dripping or silent upstream cannot pin
/// connection slots and inspection reservations indefinitely on HTTP/1.1 or
/// HTTP/2.
pub(crate) struct DeadlineBody {
    inner: ProxyBody,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl DeadlineBody {
    pub(crate) fn new(inner: ProxyBody, total: std::time::Duration) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(total)),
        }
    }
}

impl Body for DeadlineBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Poll::Ready(frame) = Pin::new(&mut this.inner).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        if std::future::Future::poll(this.deadline.as_mut(), cx).is_ready() {
            return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream response body timed out",
            )))));
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Follow a buffered allocation through body frames, clones, and slices.
pub(crate) fn with_bytes_guard<G>(bytes: Bytes, guard: Arc<G>) -> Bytes
where
    G: Send + Sync + 'static,
{
    if bytes.is_empty() {
        return bytes;
    }
    Bytes::from_owner(GuardedBytes {
        bytes,
        _guard: guard,
    })
}

struct GuardedBytes<G> {
    bytes: Bytes,
    _guard: Arc<G>,
}

impl<G> AsRef<[u8]> for GuardedBytes<G> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A body that emits a buffered prefix, then any pending frames, then streams
/// the remainder. Used on both the request and response paths when only a
/// bounded prefix was consumed for inspection.
pub struct PrefixBody {
    prefix: Bytes,
    pending: Vec<Frame<Bytes>>,
    rest: ProxyBody,
}

impl PrefixBody {
    pub fn new(prefix: Bytes, pending: Vec<Frame<Bytes>>, rest: ProxyBody) -> Self {
        Self {
            prefix,
            pending,
            rest,
        }
    }

    /// Bytes this body currently holds, used to right-size an inspection
    /// reservation once buffering is finished.
    pub(crate) fn held_bytes(&self) -> usize {
        let pending: usize = self
            .pending
            .iter()
            .filter_map(|frame| frame.data_ref())
            .map(Bytes::len)
            .sum();
        self.prefix.len().saturating_add(pending)
    }

    pub(crate) fn with_guard<G: Send + Sync + 'static>(mut self, guard: Arc<G>) -> Self {
        self.prefix = with_bytes_guard(self.prefix, Arc::clone(&guard));
        self.pending = self
            .pending
            .into_iter()
            .map(|frame| frame.map_data(|bytes| with_bytes_guard(bytes, Arc::clone(&guard))))
            .collect();
        self
    }
}

impl Body for PrefixBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let data = std::mem::take(&mut this.prefix);
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if !this.pending.is_empty() {
            return Poll::Ready(Some(Ok(this.pending.remove(0))));
        }
        loop {
            match Pin::new(&mut this.rest).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                }
                other => return other,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.pending.is_empty() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let pending: u64 = self
            .pending
            .iter()
            .filter_map(|frame| frame.data_ref())
            .map(|data| data.len() as u64)
            .sum();
        let buffered = self.prefix.len() as u64 + pending;
        let rest = self.rest.size_hint();

        let mut hint = SizeHint::new();
        hint.set_lower(buffered + rest.lower());
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + buffered);
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FrameBody {
        frames: Vec<Frame<Bytes>>,
    }

    impl Body for FrameBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            if this.frames.is_empty() {
                Poll::Ready(None)
            } else {
                Poll::Ready(Some(Ok(this.frames.remove(0))))
            }
        }
    }

    #[tokio::test]
    async fn trailers_are_dropped_from_the_forwarded_body() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-hidden", "1".parse().expect("header value"));
        let mut body = FrameBody {
            frames: vec![
                Frame::data(Bytes::from_static(b"hello")),
                Frame::trailers(trailers),
            ],
        };
        let mut pending = Vec::new();
        assert!(settle_body_end(&mut body, None, &mut pending).await);
        assert!(!settle_body_end(&mut body, None, &mut pending).await);
        assert_eq!(pending.len(), 1, "the trailer frame must be dropped");
        assert!(pending[0].data_ref().is_some());
    }
}
