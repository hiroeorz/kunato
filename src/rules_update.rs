use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{ETAG, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION};
use http::{Method, Request, StatusCode, Uri};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tracing::{info, warn};

use crate::config::{self, RulesUpdate};
use crate::error::Error;
use crate::proxy::{BodyExt, Full};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const FAILURE_RETRY: Duration = Duration::from_secs(600);
const MAX_REDIRECTS: usize = 5;
/// Redirects may leave the configured origin at most this many times. CDNs
/// legitimately bounce release assets to object storage, so one hop keeps the
/// release channel working, but a chain that keeps moving the download between
/// hosts is refused: the configured origin is the only host the operator chose.
const MAX_CROSS_HOST_REDIRECTS: usize = 2;
const MAX_CHECKSUM_BYTES: usize = 4096;
/// Detached minisign signatures are a few hundred bytes.
const MAX_SIGNATURE_BYTES: usize = 8 * 1024;
const MAX_STATE_BYTES: u64 = 16 * 1024;
/// Bound on a captured `ETag`/`Last-Modified`. They are persisted in the update
/// state next to the rollback floor, so an unbounded response header could make
/// the state file unreadable and silently erase that floor.
const MAX_VALIDATOR_BYTES: usize = 512;

type RulesClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    Updated,
    NotModified,
    NotDue,
}

/// Read the Unix timestamp (seconds) of the last successful rules update check
/// from `<rules_file>.update-state`, without mutating the state directory.
pub fn read_last_success(rules_file: &Path) -> Option<u64> {
    UpdateState::read(&state_path(rules_file)).last_success
}

/// Download, verify, validate against the whole configuration, and atomically
/// replace the rules file. `main_config` is the entry configuration whose
/// `rules_file` must resolve to `rules_file`; the candidate is compiled together
/// with the inline and overrides sources before anything is written.
pub async fn update_once(
    main_config: &Path,
    settings: &RulesUpdate,
    rules_file: &Path,
    state_file: &Path,
) -> Result<UpdateOutcome, Error> {
    let roots = crate::tls_roots::load_native_roots("rules_update");
    update_once_with_roots(main_config, settings, rules_file, state_file, roots).await
}

/// Same as [`update_once`], using a pre-loaded TLS trust store so callers can
/// drop CA directory access before performing network I/O.
pub async fn update_once_with_roots(
    main_config: &Path,
    settings: &RulesUpdate,
    rules_file: &Path,
    state_file: &Path,
    roots: Arc<rustls::RootCertStore>,
) -> Result<UpdateOutcome, Error> {
    let _lock = acquire_update_lock(rules_file).await?;
    update_once_locked(main_config, settings, rules_file, state_file, roots).await
}

async fn update_once_locked(
    main_config: &Path,
    settings: &RulesUpdate,
    rules_file: &Path,
    state_file: &Path,
    roots: Arc<rustls::RootCertStore>,
) -> Result<UpdateOutcome, Error> {
    match update_candidate(main_config, settings, rules_file, state_file, roots).await? {
        true => Ok(UpdateOutcome::Updated),
        false => Ok(UpdateOutcome::NotModified),
    }
}

/// Run [`update_once_with_roots`] only when `next_due` has elapsed (or when
/// the installed rules file is missing/empty). On failure, schedules a retry
/// after `min(interval, 10 minutes)` while preserving validators and the
/// signature replay floor. Used by `kunato update-rules --due`.
pub async fn update_due_with_roots(
    main_config: &Path,
    settings: &RulesUpdate,
    rules_file: &Path,
    state_file: &Path,
    roots: Arc<rustls::RootCertStore>,
) -> Result<UpdateOutcome, Error> {
    let _lock = acquire_update_lock(rules_file).await?;
    let state = UpdateState::read(state_file);
    let installed = std::fs::metadata(rules_file).is_ok_and(|meta| meta.len() > 0);
    if installed && delay_until_due(&state, settings).is_some() {
        return Ok(UpdateOutcome::NotDue);
    }
    match update_once_locked(main_config, settings, rules_file, state_file, roots).await {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            // Never overwrite an oversized, unreadable, or corrupted state
            // file on failure: it may carry the signed-timestamp rollback
            // floor, and clobbering it would erase replay protection on the
            // next scheduled run.
            let current = match UpdateState::read_checked(state_file) {
                Ok(state) => state,
                Err(state_err) => {
                    warn!(
                        path = %state_file.display(),
                        error = %state_err,
                        "preserving unreadable or corrupted rules update state after update failure"
                    );
                    return Err(err);
                }
            };
            let retry = settings.interval.min(FAILURE_RETRY);
            let next = UpdateState {
                next_due: Some(unix_now().saturating_add(retry.as_secs())),
                ..current
            };
            write_state(&next, state_file);
            Err(err)
        }
    }
}

async fn update_candidate(
    main_config: &Path,
    settings: &RulesUpdate,
    rules_file: &Path,
    state_file: &Path,
    roots: Arc<rustls::RootCertStore>,
) -> Result<bool, Error> {
    let Some(url) = &settings.url else {
        return Err(Error::Message(
            "rules update URL is not configured".to_owned(),
        ));
    };
    let Some(checksum_url) = &settings.checksum_url else {
        return Err(Error::Message(
            "rules update checksum URL is not configured".to_owned(),
        ));
    };

    let state = if crate::trust::RULES_KEYS.is_empty() {
        UpdateState::read(state_file)
    } else {
        UpdateState::read_checked(state_file)?
    };
    let installed_signature_timestamp = state.signature_timestamp;
    let client = build_client_with_roots(roots)?;
    let fetched = fetch(&client, url, settings.max_bytes, &state, "rules update").await?;
    let (bytes, etag, last_modified) = match fetched {
        Fetched::Body {
            bytes,
            etag,
            last_modified,
        } => (bytes, etag, last_modified),
        Fetched::NotModified { conditional } => {
            if !conditional {
                // A 304 to an unconditional GET says nothing about the
                // installed file. Clear the validators so the next attempt
                // fetches a body, and fail this update rather than record a
                // successful check.
                warn!(
                    path = %rules_file.display(),
                    "unsolicited 304 Not Modified; validators cleared"
                );
                write_state(
                    &UpdateState {
                        etag: None,
                        last_modified: None,
                        ..state
                    },
                    state_file,
                );
                return Err(Error::Message(format!(
                    "`{}` received a 304 Not Modified for an unconditional request",
                    rules_file.display()
                )));
            }
            // A 304 answer is only meaningful while the installed file still
            // holds what the validators describe and a trusted update has
            // recorded its signature timestamp. Accepting the shortcut for a
            // missing, empty, or never-verified file would leave a fresh or
            // crash-truncated install on the unsigned starter set forever on
            // channels that never change, so the validators are cleared to
            // force a fresh fetch on the next attempt.
            let present = std::fs::metadata(rules_file).is_ok_and(|meta| meta.len() > 0);
            let verified =
                crate::trust::RULES_KEYS.is_empty() || state.signature_timestamp.is_some();
            let installed = present && verified;
            let next = if installed {
                UpdateState {
                    last_success: Some(unix_now()),
                    next_due: Some(next_due(settings)),
                    ..state
                }
            } else {
                warn!(
                    path = %rules_file.display(),
                    "rules file is missing, empty, or not verified despite an unmodified response; validators cleared"
                );
                UpdateState {
                    etag: None,
                    last_modified: None,
                    ..state
                }
            };
            write_state(&next, state_file);
            if !installed {
                return Err(Error::Message(format!(
                    "`{}` is missing, empty, or unverified while the update server reports the rules as unmodified",
                    rules_file.display()
                )));
            }
            return Ok(false);
        }
    };

    let expected = fetch_checksum(&client, checksum_url).await?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        return Err(Error::Message(format!(
            "rules checksum mismatch: expected {expected}, got {actual}"
        )));
    }
    let signature_timestamp = verify_rules_signature(&client, url, settings, &bytes).await?;
    if let Some(installed) = installed_signature_timestamp
        && let Some(candidate) = signature_timestamp
        && candidate < installed
    {
        return Err(Error::Message(format!(
            "rules signature is older than the installed rule set ({candidate} < {installed}); refusing a rollback"
        )));
    }
    // An unsigned channel must not erase the replay floor established by an
    // earlier signed channel. Keeping the installed timestamp means a later
    // return to HTTPS still rejects a replayed older rule set.
    let signature_timestamp = signature_timestamp.or(installed_signature_timestamp);

    let main_config = main_config.to_path_buf();
    let rules_file = rules_file.to_path_buf();
    let state_file = state_file.to_path_buf();
    let settings = settings.clone();

    tokio::task::spawn_blocking(move || -> Result<(), Error> {
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Message("rules file is not valid UTF-8".to_owned()))?;
        // A construct this build does not implement means the published set is newer
        // than the running binary: that needs an upgrade, which is a different
        // remedy than a transient failure, so it gets its own error variant.
        let parsed =
            config::parse_rules(text).map_err(|err| match err.unsupported_construct() {
                Some(construct) => Error::RulesNeedNewerBuild(construct),
                None => err,
            })?;
        if !parsed.disabled_rules.is_empty() {
            return Err(Error::Message(
                "rules file must not contain `disabled_rules`; put them in overrides_file"
                    .to_owned(),
            ));
        }

        let candidate = config::load_with_rules_candidate(&main_config, text)?;
        match &candidate.rules_file {
            Some(installed) if same_path(installed, &rules_file) => {}
            _ => {
                return Err(Error::Message(format!(
                    "`{}` does not point `rules_file` at `{}`",
                    main_config.display(),
                    rules_file.display()
                )));
            }
        }

        write_atomic(&rules_file, &bytes)?;
        let now = unix_now();
        let next = UpdateState {
            last_success: Some(now),
            next_due: Some(
                now.saturating_add(jittered(settings.interval, settings.jitter_percent).as_secs()),
            ),
            etag,
            last_modified,
            signature_timestamp,
        };
        write_state(&next, &state_file);
        Ok(())
    })
    .await
    .map_err(|err| Error::Message(format!("rules update worker failed: {err}")))??;
    Ok(true)
}

fn same_path(a: &Path, b: &Path) -> bool {
    match (std::path::absolute(a), std::path::absolute(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn next_due(settings: &RulesUpdate) -> u64 {
    unix_now().saturating_add(jittered(settings.interval, settings.jitter_percent).as_secs())
}

pub fn state_path(rules_file: &Path) -> PathBuf {
    let file_name = rules_file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rules.yaml".to_owned());
    rules_file.with_file_name(format!("{file_name}.update-state"))
}

fn lock_path(rules_file: &Path) -> PathBuf {
    let file_name = rules_file
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rules.yaml".to_owned());
    rules_file.with_file_name(format!("{file_name}.lock"))
}

struct UpdateLock {
    _file: std::fs::File,
}

/// Serialize concurrent updater processes against the same managed rules file
/// with an exclusive `flock(2)` on `<rules_file>.lock`.
async fn acquire_update_lock(rules_file: &Path) -> Result<UpdateLock, Error> {
    let path = lock_path(rules_file);
    tokio::task::spawn_blocking(move || acquire_update_lock_sync(&path))
        .await
        .map_err(|err| Error::Message(format!("rules update lock worker failed: {err}")))?
}

fn acquire_update_lock_sync(path: &Path) -> Result<UpdateLock, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            Error::Message(format!(
                "failed to open rules update lock `{}`: {err}",
                path.display()
            ))
        })?;
    let meta = file.metadata().map_err(|err| {
        Error::Message(format!(
            "failed to inspect rules update lock `{}`: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(Error::Message(format!(
            "rules update lock `{}` is not a regular file",
            path.display()
        )));
    }
    loop {
        // SAFETY: `file` holds an open descriptor owned by this function.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(UpdateLock { _file: file });
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(Error::Message(format!(
            "failed to lock `{}`: {err}",
            path.display()
        )));
    }
}

enum Fetched {
    Body {
        bytes: Vec<u8>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified {
        /// Whether the request actually carried `If-None-Match` or
        /// `If-Modified-Since`. A 304 without a validator is not evidence
        /// that the installed file is current.
        conditional: bool,
    },
}

async fn fetch(
    client: &RulesClient,
    url: &Uri,
    max_bytes: usize,
    state: &UpdateState,
    what: &str,
) -> Result<Fetched, Error> {
    let mut current = url.clone();
    let mut cross_host_redirects = 0usize;
    for _ in 0..=MAX_REDIRECTS {
        let mut builder = Request::builder().method(Method::GET).uri(current.clone());
        let mut conditional = false;
        if let Some(etag) = &state.etag
            && let Ok(value) = HeaderValue::from_str(etag)
        {
            builder = builder.header(IF_NONE_MATCH, value);
            conditional = true;
        }
        if let Some(last_modified) = &state.last_modified
            && let Ok(value) = HeaderValue::from_str(last_modified)
        {
            builder = builder.header(IF_MODIFIED_SINCE, value);
            conditional = true;
        }
        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|err| Error::Message(format!("{what} request is invalid: {err}")))?;

        let response = tokio::time::timeout(REQUEST_TIMEOUT, client.request(request))
            .await
            .map_err(|_| Error::Message(format!("{what} request timed out")))?
            .map_err(|err| Error::Message(format!("{what} request failed: {err}")))?;

        match response.status() {
            StatusCode::OK => {
                let etag = validator_string(response.headers(), ETAG);
                let last_modified = validator_string(response.headers(), LAST_MODIFIED);
                let body = tokio::time::timeout(
                    REQUEST_TIMEOUT,
                    read_body(response.into_body(), max_bytes, what),
                )
                .await
                .map_err(|_| Error::Message(format!("{what} body read timed out")))??;
                return Ok(Fetched::Body {
                    bytes: body,
                    etag,
                    last_modified,
                });
            }
            StatusCode::NOT_MODIFIED => return Ok(Fetched::NotModified { conditional }),
            status if status.is_redirection() => {
                let Some(location) = header_string(response.headers(), LOCATION) else {
                    return Err(Error::Message(format!(
                        "{what} redirect ({status}) without a Location header"
                    )));
                };
                let target = resolve_location(&current, &location)?;
                if !redirect_allowed(url, &target) {
                    return Err(Error::Message(format!(
                        "{what} redirect to `{target}` violates the transport policy"
                    )));
                }
                if !same_host(url, &target) {
                    cross_host_redirects += 1;
                    if cross_host_redirects > MAX_CROSS_HOST_REDIRECTS {
                        return Err(Error::Message(format!(
                            "{what} redirected away from the configured origin across more than {MAX_CROSS_HOST_REDIRECTS} hosts"
                        )));
                    }
                    info!(
                        what,
                        from = %current,
                        to = %target,
                        hops = cross_host_redirects,
                        "redirect moved the download to another host"
                    );
                }
                current = target;
            }
            status => {
                return Err(Error::Message(format!("{what} request returned {status}")));
            }
        }
    }
    Err(Error::Message(format!(
        "{what} exceeded the redirect limit"
    )))
}

/// Resolve a `Location` header against the URL that produced it, supporting
/// absolute, scheme-relative, and path-relative targets.
fn resolve_location(current: &Uri, location: &str) -> Result<Uri, Error> {
    let next = Uri::from_str(location)
        .map_err(|err| Error::Message(format!("invalid redirect target `{location}`: {err}")))?;
    if next.scheme().is_some() && next.authority().is_some() {
        return Ok(next);
    }
    let mut parts = current.clone().into_parts();
    if next.authority().is_some() {
        parts.authority = next.authority().cloned();
    }
    parts.path_and_query = next.path_and_query().cloned();
    Uri::from_parts(parts)
        .map_err(|err| Error::Message(format!("invalid redirect target `{location}`: {err}")))
}

/// Redirects must never weaken transport security: an HTTPS acquisition may
/// only follow HTTPS redirects, and a loopback-HTTP acquisition may only follow
/// HTTPS or loopback HTTP. How far the download may travel away from the
/// configured origin is capped separately by [`MAX_CROSS_HOST_REDIRECTS`].
fn redirect_allowed(start: &Uri, next: &Uri) -> bool {
    match next.scheme_str() {
        Some("https") => next.authority().is_some(),
        Some("http") => {
            start.scheme_str() != Some("https")
                && next
                    .authority()
                    .is_some_and(|authority| host_is_loopback(authority.host()))
        }
        _ => false,
    }
}

/// Bracket-stripped host, so IPv6 literals compare like their textual form.
fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

/// The rules download stays on the configured origin apart from CDN hops:
/// hostnames compare case-insensitively and ports and IPv6 brackets do not
/// make a different host.
fn same_host(a: &Uri, b: &Uri) -> bool {
    match (a.authority(), b.authority()) {
        (Some(a), Some(b)) => bare_host(a.host()).eq_ignore_ascii_case(bare_host(b.host())),
        _ => false,
    }
}

fn host_is_loopback(host: &str) -> bool {
    let host = bare_host(host);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// A response validator bounded to a value that cannot make the state file
/// unreadable. A longer value is ignored (the next update simply refetches).
fn validator_string(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    header_string(headers, name).filter(|value| value.len() <= MAX_VALIDATOR_BYTES)
}

fn header_string(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Verify the detached minisign signature published next to the rule set.
/// With no trusted key configured this is skipped with a warning so existing
/// installs keep updating until keys are embedded.
async fn verify_rules_signature(
    client: &RulesClient,
    rules_url: &Uri,
    settings: &RulesUpdate,
    bytes: &[u8],
) -> Result<Option<u64>, Error> {
    if crate::trust::RULES_KEYS.is_empty() {
        warn_once_no_rules_key();
        return Ok(None);
    }
    // Loopback HTTP is the documented development/local-mirror path (plain
    // HTTP is rejected for any other host). It is accepted only when the
    // operator opted in with `rules_update.allow_unsigned`, and every install
    // is logged: any local process that owns the port can replace the bytes.
    if rules_url.scheme_str() == Some("http") {
        if !settings.allow_unsigned {
            return Err(Error::Message(
                "rules update URL uses plain HTTP without `rules_update.allow_unsigned: true`; refusing an unsigned rule set"
                    .to_owned(),
            ));
        }
        warn!(
            url = %rules_url,
            "installing a rule set from an unsigned loopback HTTP URL because rules_update.allow_unsigned is enabled"
        );
        return Ok(None);
    }
    let signature_url = signature_url(rules_url)?;
    let fetched = fetch(
        client,
        &signature_url,
        MAX_SIGNATURE_BYTES,
        &UpdateState::default(),
        "rules signature",
    )
    .await?;
    let Fetched::Body {
        bytes: signature, ..
    } = fetched
    else {
        return Err(Error::Message(
            "rules signature request was unexpectedly not modified".to_owned(),
        ));
    };
    check_rules_signature(crate::trust::RULES_KEYS, bytes, &signature)
}

/// Verify the downloaded signature against the embedded rules keys. A trusted
/// key requires a signed timestamp so a replay of an older, validly signed
/// rule set can be rejected.
fn check_rules_signature(
    keys: &[&str],
    bytes: &[u8],
    signature: &[u8],
) -> Result<Option<u64>, Error> {
    if keys.is_empty() {
        return Ok(None);
    }
    let signature = std::str::from_utf8(signature)
        .map_err(|_| Error::Message("rules signature is not valid UTF-8".to_owned()))?;
    let parsed = crate::signing::parse_signature(signature)
        .map_err(|err| Error::Signature(err.to_string()))?;
    let timestamp = parsed.timestamp().ok_or_else(|| {
        Error::Message(
            "rules signature has no signed timestamp; refusing a rollback-unsafe update".to_owned(),
        )
    })?;
    match crate::trust::verify(keys, bytes, signature)
        .map_err(|err| Error::Signature(err.to_string()))?
    {
        crate::trust::Verification::Verified => Ok(Some(timestamp)),
        crate::trust::Verification::NoTrustedKeys => Ok(None),
    }
}

fn warn_once_no_rules_key() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        warn!(
            "no rules signing key is embedded in this build; rules are verified by checksum only"
        );
    });
}

/// The detached signature is published next to the rule set as
/// `<rules url>.minisig`.
fn signature_url(rules_url: &Uri) -> Result<Uri, Error> {
    let text = rules_url.to_string();
    if text.contains('?') || text.contains('#') {
        return Err(Error::Message(
            "rules update URL must not carry a query or fragment to locate its signature"
                .to_owned(),
        ));
    }
    format!("{text}.minisig")
        .parse()
        .map_err(|_| Error::Message("invalid rules signature URL".to_owned()))
}

async fn fetch_checksum(client: &RulesClient, url: &Uri) -> Result<String, Error> {
    let fetched = fetch(
        client,
        url,
        MAX_CHECKSUM_BYTES,
        &UpdateState::default(),
        "checksum",
    )
    .await?;
    let Fetched::Body { bytes, .. } = fetched else {
        return Err(Error::Message(
            "checksum request was unexpectedly not modified".to_owned(),
        ));
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::Message("checksum file is not valid UTF-8".to_owned()))?;
    parse_checksum(text)
}

fn parse_checksum(text: &str) -> Result<String, Error> {
    let token = text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Message(
            "checksum file does not contain a sha256 digest".to_owned(),
        ));
    }
    Ok(token)
}

fn build_client_with_roots(roots: Arc<rustls::RootCertStore>) -> Result<RulesClient, Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| Error::Message(format!("failed to initialize TLS client: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

fn build_client() -> Result<RulesClient, Error> {
    build_client_with_roots(crate::tls_roots::load_native_roots("rules_update"))
}

async fn read_body(mut body: Incoming, max_bytes: usize, what: &str) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|err| Error::Message(format!("failed to read {what} body: {err}")))?;
        if let Some(chunk) = frame.data_ref() {
            if bytes.len() + chunk.len() > max_bytes {
                return Err(Error::Message(format!(
                    "{what} body exceeds the {max_bytes} byte limit"
                )));
            }
            bytes.extend_from_slice(chunk);
        }
    }
    Ok(bytes)
}

/// Download a small release asset (for example the installer script) with the
/// same transport policy the rules updater uses: HTTPS with system roots,
/// bounded redirects, and bounded size. Used by `kunato upgrade`.
pub async fn fetch_release_asset(url: &str, max_bytes: usize) -> Result<Vec<u8>, Error> {
    let uri: Uri = url
        .parse()
        .map_err(|err| Error::Message(format!("invalid URL `{url}`: {err}")))?;
    let client = build_client()?;
    match fetch(
        &client,
        &uri,
        max_bytes,
        &UpdateState::default(),
        "release download",
    )
    .await?
    {
        Fetched::Body { bytes, .. } => Ok(bytes),
        Fetched::NotModified { .. } => Err(Error::Message(
            "release download was unexpectedly not modified".to_owned(),
        )),
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rules.yaml".to_owned());
    let temporary = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        random_suffix()
    ));
    let (owner, mode) = target_attributes(path, parent);
    // Flush to stable storage before the rename commit and sync the directory
    // afterwards: a crash in between must not leave an empty or truncated
    // rules file behind on the next restart.
    let result = (|| -> std::io::Result<()> {
        // A rename replaces the inode, so the new file inherits the owner and
        // mode of the file it replaces (or a readable default). Otherwise a
        // root `update-rules` run would leave a root-owned 0600 file that the
        // service user can no longer read.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        // The parent directory is writable by the service user, so the
        // temporary name can be unlinked and replaced by a symlink after
        // `create_new`. Keep the descriptor and apply ownership through it;
        // resolving the path again would chown an attacker-chosen target.
        // Only root runs (for example the installer) need `fchown` to hand the
        // replaced file back to the service user. Unprivileged `kunato-updater`
        // inherits its primary group (`kunato-rules`), so its seccomp allowlist
        // does not need to permit `fchown`.
        let is_root = unsafe { libc::geteuid() } == 0;
        if is_root
            && let Some((uid, gid)) = owner
            && let Err(err) = set_owner(&file, uid, gid)
        {
            warn!(error = %err, path = %temporary.display(), "failed to keep the rule file owner");
        }
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        // A raced rename can install a symlink instead of the inode we wrote.
        // Verify the installed path is our descriptor before reporting success.
        // Only unlink a non-regular replacement (such as a planted symlink):
        // never delete a regular file committed by another concurrent writer.
        let written = file.metadata()?;
        let installed = std::fs::symlink_metadata(path)?;
        if !installed.file_type().is_file() {
            let _ = std::fs::remove_file(path);
            return Err(std::io::Error::other(
                "the rules file was replaced by a non-regular file during the atomic write",
            ));
        }
        if installed.dev() != written.dev() || installed.ino() != written.ino() {
            return Err(std::io::Error::other(
                "the rules file was replaced during the atomic write",
            ));
        }
        drop(file);
        if let Ok(dir) = std::fs::File::open(parent) {
            // Best effort; some filesystems do not support directory fsync.
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = std::fs::remove_file(&temporary);
            Err(Error::Message(format!(
                "failed to replace `{}`: {err}",
                path.display()
            )))
        }
    }
}

/// Owner and mode the replaced file should keep: the existing regular file's,
/// or the state directory's with a readable default for a fresh install or a
/// non-regular replacement target. A symlink is never followed: its target is
/// outside the writer's control.
fn target_attributes(path: &Path, parent: &Path) -> (Option<(u32, u32)>, u32) {
    use std::os::unix::fs::MetadataExt;

    let parent_owner = std::fs::metadata(parent)
        .ok()
        .map(|metadata| (metadata.uid(), metadata.gid()));
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.is_file()
    {
        let file_owner = (metadata.uid(), metadata.gid());
        // If `kunato init` wrote a root-owned stub inside a state directory
        // owned by the service user, hand the replaced file to the directory's
        // owner so the service can read and update it.
        let owner = match parent_owner {
            Some(dir_owner) if file_owner.0 == 0 && dir_owner.0 != 0 => Some(dir_owner),
            _ => Some(file_owner),
        };
        return (owner, metadata.mode() & 0o777);
    }
    (parent_owner, 0o640)
}

fn set_owner(file: &std::fs::File, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;

    // SAFETY: the descriptor stays open for the call and `fchown` does not
    // retain it.
    let result = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// An unpredictable suffix so a temporary file cannot be pre-created or
/// guessed by another local user.
fn random_suffix() -> String {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};

    let mut bytes = [0u8; 4];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return std::process::id().to_string();
    }
    let mut suffix = String::with_capacity(8);
    for byte in bytes {
        let _ = write!(suffix, "{byte:02x}");
    }
    suffix
}

fn write_state(state: &UpdateState, path: &Path) {
    if let Err(err) = state.write(path) {
        warn!(error = %err, "failed to persist rules update state");
    }
}

#[derive(Debug, Clone, Default)]
struct UpdateState {
    last_success: Option<u64>,
    next_due: Option<u64>,
    etag: Option<String>,
    last_modified: Option<String>,
    signature_timestamp: Option<u64>,
}

impl UpdateState {
    fn read(path: &Path) -> Self {
        let Ok(metadata) = std::fs::metadata(path) else {
            return Self::default();
        };
        if metadata.len() > MAX_STATE_BYTES {
            warn!(path = %path.display(), "rules update state file is too large; ignoring it");
            return Self::default();
        }
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse(&text)
    }

    /// Read the state for an update, failing closed when a state file exists but
    /// cannot be used. With a trusted rules key configured, the signed-timestamp
    /// floor is the only replay guard, so an unreadable or oversized file must
    /// not be treated as a first install.
    fn read_checked(path: &Path) -> Result<Self, Error> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(Error::Message(format!(
                    "rules update state is unreadable: {err}"
                )));
            }
        };
        if metadata.len() > MAX_STATE_BYTES {
            return Err(Error::Message(
                "rules update state is too large; refusing a rollback-unsafe update".to_owned(),
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|err| Error::Message(format!("rules update state is unreadable: {err}")))?;
        Self::parse_checked(&text)
    }

    fn parse_checked(text: &str) -> Result<Self, Error> {
        let mut state = Self::default();
        let mut seen_signature_timestamp = false;
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(Error::Message(
                    "rules update state contains a malformed entry; refusing a rollback-unsafe update"
                        .to_owned(),
                ));
            };
            match key.trim() {
                "last_success" => state.last_success = value.trim().parse().ok(),
                "next_due" => state.next_due = value.trim().parse().ok(),
                "etag" if !value.trim().is_empty() => state.etag = Some(value.trim().to_owned()),
                "last_modified" if !value.trim().is_empty() => {
                    state.last_modified = Some(value.trim().to_owned());
                }
                "signature_timestamp" => {
                    if seen_signature_timestamp {
                        return Err(Error::Message(
                            "rules update state contains duplicate signature_timestamp entries; refusing a rollback-unsafe update"
                                .to_owned(),
                        ));
                    }
                    let parsed = value.trim().parse::<u64>().map_err(|_| {
                        Error::Message(
                            "rules update state contains an invalid signature_timestamp; refusing a rollback-unsafe update"
                                .to_owned(),
                        )
                    })?;
                    seen_signature_timestamp = true;
                    state.signature_timestamp = Some(parsed);
                }
                _ => {}
            }
        }
        Ok(state)
    }

    fn parse(text: &str) -> Self {
        let mut state = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key.trim() {
                "last_success" => state.last_success = value.trim().parse().ok(),
                "next_due" => state.next_due = value.trim().parse().ok(),
                "etag" if !value.trim().is_empty() => state.etag = Some(value.trim().to_owned()),
                "last_modified" if !value.trim().is_empty() => {
                    state.last_modified = Some(value.trim().to_owned());
                }
                "signature_timestamp" => {
                    state.signature_timestamp = value.trim().parse().ok();
                }
                _ => {}
            }
        }
        state
    }

    fn write(&self, path: &Path) -> Result<(), Error> {
        let mut text = String::with_capacity(256);
        if let Some(last_success) = self.last_success {
            let _ = writeln!(text, "last_success={last_success}");
        }
        if let Some(next_due) = self.next_due {
            let _ = writeln!(text, "next_due={next_due}");
        }
        if let Some(etag) = &self.etag {
            let _ = writeln!(text, "etag={etag}");
        }
        if let Some(last_modified) = &self.last_modified {
            let _ = writeln!(text, "last_modified={last_modified}");
        }
        if let Some(signature_timestamp) = self.signature_timestamp {
            let _ = writeln!(text, "signature_timestamp={signature_timestamp}");
        }
        write_atomic(path, text.as_bytes())
    }
}

fn delay_until_due(state: &UpdateState, settings: &RulesUpdate) -> Option<Duration> {
    let delay = if let Some(next_due) = state.next_due {
        Duration::from_secs(next_due).checked_sub(Duration::from_secs(unix_now()))
    } else {
        let last_success = state.last_success?;
        Duration::from_secs(last_success)
            .saturating_add(settings.interval)
            .checked_sub(Duration::from_secs(unix_now()))
    };
    // `next_due` has second granularity, so it equals `now` for up to a second
    // after it is written; sleeping at least a second avoids a busy loop
    // without re-checking the remote immediately.
    delay.map(|delay| delay.max(Duration::from_secs(1)))
}

/// Randomize the next check by the configured percentage in both directions:
/// the result falls in `[interval * (1 - percent/100), interval * (1 + percent/100)]`.
fn jittered(interval: Duration, percent: u8) -> Duration {
    if percent == 0 {
        return interval;
    }
    let base = interval.as_millis();
    let spread = base.saturating_mul(u128::from(percent)) / 100;
    if spread == 0 {
        return interval;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u128::from(duration.subsec_nanos()))
        .unwrap_or(0);
    let offset = nanos % spread.saturating_mul(2).saturating_add(1);
    let millis = base.saturating_sub(spread).saturating_add(offset);
    Duration::from_millis(u64::try_from(millis).unwrap_or(u64::MAX))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_path_appends_suffix() {
        assert_eq!(
            state_path(Path::new("/var/lib/kunato/rules/rules.yaml")),
            PathBuf::from("/var/lib/kunato/rules/rules.yaml.update-state")
        );
    }

    #[test]
    fn parses_sha256sum_style_checksum() {
        let digest = "a".repeat(64);
        let text = format!("{digest}  rules.yaml\n");
        assert_eq!(parse_checksum(&text).expect("valid"), digest);
    }

    #[test]
    fn rejects_short_checksums() {
        assert!(parse_checksum("abc rules.yaml").is_err());
        assert!(parse_checksum("").is_err());
        assert!(parse_checksum(&format!("{}z", "a".repeat(63))).is_err());
    }

    #[test]
    fn sha256_hex_matches_known_vectors() {
        let padding_boundary = [b'a'; 55];
        let full_block = [b'a'; 64];
        let cases: &[(&[u8], &str)] = &[
            // Empty input.
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            // "abc" from the NIST test suite.
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            // 56 bytes: the padding no longer fits in the final block.
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            // 55 bytes: the largest message whose padding fits in one block.
            (
                &padding_boundary,
                "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
            ),
            // 64 bytes: one full block plus a padding block.
            (
                &full_block,
                "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
            ),
        ];
        for &(input, expected) in cases {
            assert_eq!(sha256_hex(input), expected);
        }
    }

    #[test]
    fn jitter_stays_within_bounds() {
        let interval = Duration::from_secs(3600);
        for _ in 0..256 {
            let jittered = jittered(interval, 10);
            assert!(jittered >= Duration::from_secs(3240));
            assert!(jittered <= Duration::from_secs(3960));
        }
        assert_eq!(jittered(interval, 0), interval);
        for _ in 0..256 {
            let jittered = jittered(interval, 50);
            assert!(jittered >= Duration::from_secs(1800));
            assert!(jittered <= Duration::from_secs(5400));
        }
    }

    #[test]
    fn delay_is_none_without_a_successful_check() {
        let settings = RulesUpdate::default();
        assert!(delay_until_due(&UpdateState::default(), &settings).is_none());
    }

    #[test]
    fn delay_counts_down_from_last_success() {
        let settings = RulesUpdate {
            interval: Duration::from_secs(60),
            ..RulesUpdate::default()
        };
        let state = UpdateState {
            last_success: Some(unix_now().saturating_sub(30)),
            ..UpdateState::default()
        };
        let delay = delay_until_due(&state, &settings).expect("due in the future");
        assert!(delay <= Duration::from_secs(30));
        assert!(delay >= Duration::from_secs(25));
    }

    #[test]
    fn delay_prefers_the_jittered_next_due() {
        let settings = RulesUpdate {
            interval: Duration::from_secs(3600),
            jitter_percent: 10,
            ..RulesUpdate::default()
        };
        let now = unix_now();
        let state = UpdateState {
            last_success: Some(now),
            next_due: Some(now.saturating_add(3240)),
            ..UpdateState::default()
        };
        let delay = delay_until_due(&state, &settings).expect("due in the future");
        assert!(delay <= Duration::from_secs(3240));
        assert!(delay >= Duration::from_secs(3235));
    }

    #[test]
    fn redirect_policy_rejects_downgrades_and_remote_http() {
        let https_start: Uri = "https://rules.example/path".parse().expect("valid URI");
        let http_loopback: Uri = "http://127.0.0.1:8080/path".parse().expect("valid URI");

        assert!(redirect_allowed(
            &https_start,
            &"https://mirror.example/rules".parse().expect("valid URI")
        ));
        assert!(!redirect_allowed(
            &https_start,
            &"http://127.0.0.1:8080/rules".parse().expect("valid URI")
        ));
        assert!(!redirect_allowed(
            &https_start,
            &"http://rules.example/rules".parse().expect("valid URI")
        ));
        assert!(redirect_allowed(
            &http_loopback,
            &"https://rules.example/rules".parse().expect("valid URI")
        ));
        assert!(redirect_allowed(
            &http_loopback,
            &"http://localhost:9090/rules".parse().expect("valid URI")
        ));
        assert!(!redirect_allowed(
            &http_loopback,
            &"http://rules.example/rules".parse().expect("valid URI")
        ));
        assert!(!redirect_allowed(
            &http_loopback,
            &"ftp://rules.example/rules".parse().expect("valid URI")
        ));
    }

    #[test]
    fn same_host_lookup_ignores_case_ports_and_ipv6_brackets() {
        let origin: Uri = "https://Mirror.Example/rules.yaml"
            .parse()
            .expect("valid URI");

        assert!(same_host(
            &origin,
            &"https://mirror.example/rules".parse().expect("valid URI")
        ));
        assert!(same_host(
            &origin,
            &"https://MIRROR.EXAMPLE:8443/rules"
                .parse()
                .expect("valid URI")
        ));
        assert!(!same_host(
            &origin,
            &"https://mirror.other.example/rules"
                .parse()
                .expect("valid URI")
        ));

        let ipv6: Uri = "https://[::1]:8080/rules.yaml".parse().expect("valid URI");
        assert!(same_host(
            &ipv6,
            &"https://[::1]:9090/rules".parse().expect("valid URI")
        ));
        assert!(!same_host(
            &ipv6,
            &"https://[::2]:8080/rules".parse().expect("valid URI")
        ));
    }

    #[test]
    fn relative_redirects_resolve_against_the_current_url() {
        let current: Uri = "https://rules.example/v1/rules.yaml"
            .parse()
            .expect("valid URI");
        assert_eq!(
            resolve_location(&current, "/v2/rules.yaml").expect("resolved"),
            "https://rules.example/v2/rules.yaml"
                .parse::<Uri>()
                .expect("valid URI")
        );
        assert_eq!(
            resolve_location(&current, "https://other.example/rules.yaml").expect("resolved"),
            "https://other.example/rules.yaml"
                .parse::<Uri>()
                .expect("valid URI")
        );
    }

    #[test]
    fn state_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        let state = UpdateState {
            last_success: Some(42),
            next_due: Some(3600),
            etag: Some("\"abc\"".to_owned()),
            last_modified: Some("Wed, 21 Oct 2015 07:28:00 GMT".to_owned()),
            signature_timestamp: Some(1_700_000_000),
        };
        state.write(&path).expect("write state");
        let read = UpdateState::read(&path);
        assert_eq!(read.last_success, Some(42));
        assert_eq!(read.next_due, Some(3600));
        assert_eq!(read.etag.as_deref(), Some("\"abc\""));
        assert_eq!(
            read.last_modified.as_deref(),
            Some("Wed, 21 Oct 2015 07:28:00 GMT")
        );
    }

    #[test]
    fn a_normal_state_preserves_the_signature_floor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        UpdateState {
            signature_timestamp: Some(1_700_000_000),
            ..UpdateState::default()
        }
        .write(&path)
        .expect("write state");
        let read = UpdateState::read_checked(&path).expect("readable state");
        assert_eq!(read.signature_timestamp, Some(1_700_000_000));
    }

    #[test]
    fn an_oversized_state_file_is_not_treated_as_a_first_install() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        let text = format!(
            "signature_timestamp=1700000000\netag=\"{}\"\n",
            "a".repeat(MAX_STATE_BYTES as usize)
        );
        std::fs::write(&path, text).expect("write state");
        assert!(std::fs::metadata(&path).expect("metadata").len() > MAX_STATE_BYTES);
        // The lenient reader used for scheduling drops the whole state; an
        // update must fail closed instead of accepting an older signed set.
        assert!(UpdateState::read(&path).signature_timestamp.is_none());
        assert!(UpdateState::read_checked(&path).is_err());
        assert!(
            UpdateState::read_checked(&dir.path().join("missing")).is_ok(),
            "a missing state file is a first install"
        );
    }

    #[test]
    fn an_unreadable_state_file_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state");
        std::fs::create_dir(&path).expect("directory at the state path");
        assert!(UpdateState::read_checked(&path).is_err());
    }

    #[test]
    fn response_validators_beyond_the_state_bound_are_ignored() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            ETAG,
            HeaderValue::from_str(&format!("\"{}\"", "a".repeat(1024))).expect("etag"),
        );
        assert_eq!(validator_string(&headers, ETAG), None);
        headers.insert(ETAG, HeaderValue::from_static("\"short\""));
        assert_eq!(
            validator_string(&headers, ETAG).as_deref(),
            Some("\"short\"")
        );
    }

    #[test]
    fn the_signature_url_is_the_rules_url_plus_minisig() {
        let url: Uri = "https://example.com/dist/rules.yaml"
            .parse()
            .expect("valid url");
        assert_eq!(
            signature_url(&url).expect("signature url").to_string(),
            "https://example.com/dist/rules.yaml.minisig"
        );
        let url: Uri = "https://example.com/rules.yaml?token=1"
            .parse()
            .expect("valid url");
        assert!(signature_url(&url).is_err(), "query strings are ambiguous");
    }

    #[test]
    fn a_signature_is_checked_only_when_a_key_is_configured() {
        assert!(check_rules_signature(&[], b"rules", b"not a signature").is_ok());
        let error = check_rules_signature(&["not a key"], b"rules", b"not a signature")
            .expect_err("configured key must enforce the check");
        assert!(matches!(error, Error::Signature(_)), "{error:?}");
    }

    #[test]
    fn a_due_timer_never_returns_a_zero_delay() {
        use crate::config::RulesUpdate;

        let settings = RulesUpdate::default();
        let now = unix_now();
        let state = UpdateState {
            next_due: Some(now + 1),
            ..UpdateState::default()
        };
        assert_eq!(
            delay_until_due(&state, &settings),
            Some(Duration::from_secs(1)),
            "a timer that just came due must not spin"
        );

        let state = UpdateState {
            next_due: Some(now + 60),
            ..UpdateState::default()
        };
        let delay = delay_until_due(&state, &settings).expect("future delay");
        assert!(
            (58..=60).contains(&delay.as_secs()),
            "unexpected delay: {delay:?}"
        );
    }

    #[test]
    fn write_atomic_keeps_the_replaced_files_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        std::fs::write(&path, b"old").expect("seed");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("set mode");

        write_atomic(&path, b"new").expect("atomic write");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the reader must keep access after the swap");
    }

    #[test]
    fn a_symlink_replacement_target_uses_safe_defaults() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").expect("seed");
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600))
            .expect("set mode");
        let path = dir.path().join("rules.yaml");
        symlink(&victim, &path).expect("symlink");

        let parent = std::fs::metadata(dir.path()).expect("parent metadata");
        assert_eq!(
            target_attributes(&path, dir.path()),
            (Some((parent.uid(), parent.gid())), 0o640),
            "a symlink must not contribute its target's owner or mode"
        );
    }

    #[test]
    fn write_atomic_replaces_a_symlink_with_a_regular_file() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").expect("seed");
        let path = dir.path().join("rules.yaml");
        symlink(&victim, &path).expect("symlink");

        write_atomic(&path, b"new").expect("atomic write");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        assert_eq!(std::fs::read(&victim).expect("victim read"), b"victim");
    }

    #[test]
    fn set_owner_changes_the_open_inode_not_a_planted_symlink() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").expect("seed");
        let before = std::fs::metadata(&victim).expect("metadata");

        let temporary = dir.path().join("temporary");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .expect("create temporary");
        std::fs::remove_file(&temporary).expect("unlink temporary");
        symlink(&victim, &temporary).expect("plant symlink");

        // SAFETY: the test only reads the process credentials.
        let uid = unsafe { libc::getuid() };
        // SAFETY: the test only reads the process credentials.
        let gid = unsafe { libc::getgid() };
        set_owner(&file, uid, gid).expect("fchown the open descriptor");

        let after = std::fs::metadata(&victim).expect("metadata");
        assert_eq!(
            (before.ctime(), before.ctime_nsec()),
            (after.ctime(), after.ctime_nsec()),
            "the descriptor ownership change must not follow the planted link"
        );
    }

    #[test]
    fn corrupted_or_duplicate_signature_timestamp_fails_checked_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, content) in [
            ("non-numeric", "signature_timestamp=not-a-number\n"),
            ("empty", "signature_timestamp=\n"),
            (
                "duplicate",
                "signature_timestamp=1700000000\nsignature_timestamp=1600000000\n",
            ),
            ("truncated", "signature_timest"),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, content).expect("write");
            assert!(
                UpdateState::read_checked(&path).is_err(),
                "case `{name}` must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn due_update_failure_does_not_clobber_oversized_or_corrupt_state() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rules_file = dir.path().join("rules.yaml");
        let state_file = state_path(&rules_file);
        let config_file = dir.path().join("kunato.yaml");
        std::fs::write(
            &config_file,
            "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:8080\n",
        )
        .expect("write config");
        let original = format!(
            "signature_timestamp=1700000000\netag=\"{}\"\n",
            "a".repeat(MAX_STATE_BYTES as usize)
        );
        std::fs::write(&state_file, &original).expect("write oversized state");

        let settings = RulesUpdate {
            enabled: true,
            url: None, // forces immediate failure
            ..RulesUpdate::default()
        };
        let roots = Arc::new(rustls::RootCertStore::empty());
        let res =
            update_due_with_roots(&config_file, &settings, &rules_file, &state_file, roots).await;
        assert!(res.is_err());
        assert_eq!(
            std::fs::read_to_string(&state_file).expect("read state"),
            original,
            "oversized state file containing rollback floor must not be overwritten on error"
        );
    }
}
