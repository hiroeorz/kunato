use std::time::Duration;

use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::Error as ClientError;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioTimer};

use crate::proxy::ProxyBody;

const UPSTREAM_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UPSTREAM_POOL_MAX_IDLE_PER_HOST: usize = 64;

#[derive(Clone)]
pub struct UpstreamClient {
    client: Client<HttpConnector, ProxyBody>,
    connect_timeout: Duration,
}

impl UpstreamClient {
    pub fn new(connect_timeout: Duration) -> Self {
        Self::with_pool_limits(
            connect_timeout,
            UPSTREAM_POOL_IDLE_TIMEOUT,
            UPSTREAM_POOL_MAX_IDLE_PER_HOST,
        )
    }

    fn with_pool_limits(
        connect_timeout: Duration,
        idle_timeout: Duration,
        max_idle_per_host: usize,
    ) -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(connect_timeout));
        connector.enforce_http(true);
        let client = Client::builder(TokioExecutor::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(idle_timeout)
            .pool_max_idle_per_host(max_idle_per_host)
            .build(connector);
        Self {
            client,
            connect_timeout,
        }
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub async fn request(
        &self,
        request: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ClientError> {
        self.client.request(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn idle_upstream_pool_connections_close_after_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 512];
            let _ = socket.read(&mut req_buf).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                )
                .await;
            // Wait until the pooled idle connection is closed by the client.
            let mut eof_buf = [0u8; 16];
            let n = socket.read(&mut eof_buf).await.unwrap_or(0);
            let _ = closed_tx.send(n == 0);
        });

        let client =
            UpstreamClient::with_pool_limits(Duration::from_secs(2), Duration::from_millis(150), 8);
        let req = Request::builder()
            .uri(format!("http://{addr}/"))
            .body(crate::proxy::full_body(Bytes::new()))
            .expect("req");
        let resp = client.request(req).await.expect("response");
        assert_eq!(resp.status(), http::StatusCode::OK);
        drop(resp);

        let closed = tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("idle pooled socket must close before timeout")
            .expect("channel");
        assert!(
            closed,
            "upstream must observe clean EOF after pool idle timeout"
        );
    }
}
