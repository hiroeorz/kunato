//! Shared native root CA store loading for pre-sandbox initialization.
//!
//! Loading the platform trust store once during Stage 1 lets Stage 2 remove
//! every CA certificate directory and `SSL_CERT_FILE`/`SSL_CERT_DIR` entry
//! from the active Landlock domain before the Tokio runtime starts.

use std::sync::Arc;

use tracing::{debug, warn};

/// Load native platform root certificates into a shared `rustls::RootCertStore`.
pub fn load_native_roots(context: &str) -> Arc<rustls::RootCertStore> {
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        debug!(
            context,
            errors = native.errors.len(),
            "failed to load some native CA certificates"
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in native.certs {
        let _ = roots.add(certificate);
    }
    if roots.is_empty() {
        warn!(
            context,
            "no native CA certificates found; outbound HTTPS requests will fail until a trust store is available"
        );
    }
    Arc::new(roots)
}
