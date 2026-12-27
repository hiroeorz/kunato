use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::config::{CompiledConfig, PreparedSpec};
use crate::metrics::Metrics;
use crate::rules_update;
use crate::sandbox::ActiveSandbox;
use crate::snapshot::Snapshot;

#[cfg(not(test))]
const POLL_INTERVAL: Duration = Duration::from_secs(2);
#[cfg(test)]
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// All files that make up the active configuration: the main file, the managed
/// rules file, and the optional overrides file.
pub fn source_paths(main: &Path, config: &CompiledConfig) -> Vec<PathBuf> {
    let mut paths = vec![absolute(main)];
    if let Some(path) = &config.rules_file {
        paths.push(absolute(path));
    }
    if let Some(path) = &config.overrides_file {
        paths.push(absolute(path));
    }
    paths
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

type Stamp = Option<(SystemTime, u64)>;
type Stamps = BTreeMap<PathBuf, Stamp>;

/// Stamps of the sources that produced the active snapshot. Shared so a reload
/// triggered by the rules updater (or SIGHUP) also tells the file watcher that
/// it already applied the change; otherwise the watcher would compile the very
/// same files again on its next tick.
static APPLIED_STAMPS: std::sync::Mutex<Option<Stamps>> = std::sync::Mutex::new(None);

/// Stamps of the last configuration edit rejected during polling, preventing
/// the 2-second poll loop from repeating identical `error!` logs and
/// `ReloadFailure` increments until a file actually changes again.
static REJECTED_STAMPS: std::sync::Mutex<Option<Stamps>> = std::sync::Mutex::new(None);

fn record_stamps_map(stamps: Stamps) {
    let mut applied = APPLIED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *applied = Some(stamps);
    clear_rejected_stamps();
}

fn record_rejected_stamps(stamps: Stamps) {
    let mut rejected = REJECTED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *rejected = Some(stamps);
}

fn rejected_stamps() -> Option<Stamps> {
    REJECTED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

fn clear_rejected_stamps() {
    *REJECTED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

fn record_stamps(sources: &[PathBuf]) {
    record_stamps_map(source_stamps(sources));
}

pub(crate) fn lock_reload() -> std::sync::MutexGuard<'static, ()> {
    RELOAD_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn file_stamp(path: &Path) -> Stamp {
    std::fs::metadata(path)
        .ok()
        .and_then(|metadata| Some((metadata.modified().ok()?, metadata.len())))
}

fn applied_stamps() -> Option<Stamps> {
    APPLIED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

#[cfg(test)]
fn reset_applied_stamps() {
    *APPLIED_STAMPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    clear_rejected_stamps();
}

#[cfg(test)]
static TEST_STAMP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes unit tests that share the process-wide watcher stamp state.
#[cfg(test)]
pub(crate) fn lock_test_stamps() -> std::sync::MutexGuard<'static, ()> {
    TEST_STAMP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub async fn watch(
    path: PathBuf,
    config: Arc<Snapshot<CompiledConfig>>,
    metrics: Arc<Metrics>,
    disable_protection: bool,
    sandbox: Option<Arc<ActiveSandbox>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let main = absolute(&path);
    let initial = source_paths(&main, &config.load());
    // Seed the shared stamps with what the active snapshot was built from so
    // the first tick does not look like a change.
    if applied_stamps().is_none() {
        record_stamps(&initial);
    }
    let mut last_state_stamp: Stamp = config
        .load()
        .rules_file
        .as_deref()
        .map(|rules| file_stamp(&rules_update::state_path(rules)))
        .unwrap_or(None);
    let mut poll = tokio::time::interval(POLL_INTERVAL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    info!(
        paths = ?initial,
        "watching configuration for changes"
    );

    loop {
        if *shutdown.borrow() {
            break;
        }
        let changed = tokio::select! {
            _ = shutdown.changed() => break,
            _ = poll.tick() => {
                // Keep `kunato_rules_last_success_timestamp_seconds` up to date
                // when the external `kunato update-rules` timer writes a
                // `NotModified` update-state file without rewriting `rules.yaml`.
                let current_rules = config.load().rules_file.clone();
                if let Some(rules_file) = current_rules.as_deref() {
                    let state_stamp = file_stamp(&rules_update::state_path(rules_file));
                    if state_stamp != last_state_stamp {
                        last_state_stamp = state_stamp;
                        if let Some(ts) = rules_update::read_last_success(rules_file) {
                            metrics.record_rules_last_success(ts);
                        }
                    }
                }
                let sources = source_paths(&main, &config.load());
                let current = source_stamps(&sources);
                let matches_applied = applied_stamps().is_some_and(|applied| current == applied);
                let matches_rejected = rejected_stamps().is_some_and(|rejected| current == rejected);
                !matches_applied && !matches_rejected
            }
        };
        if changed {
            let path = main.clone();
            let reload_config = Arc::clone(&config);
            let metrics = Arc::clone(&metrics);
            let sandbox = sandbox.clone();
            if let Err(err) = tokio::task::spawn_blocking(move || {
                reload_with_sandbox(
                    &path,
                    &reload_config,
                    &metrics,
                    disable_protection,
                    sandbox.as_deref(),
                    false,
                )
            })
            .await
            {
                error!(error = %err, "configuration reload task failed");
            }
        }
    }
}

fn source_stamps(paths: &[PathBuf]) -> BTreeMap<PathBuf, Option<(SystemTime, u64)>> {
    paths
        .iter()
        .map(|path| {
            let stamp = std::fs::metadata(path)
                .ok()
                .and_then(|metadata| Some((metadata.modified().ok()?, metadata.len())));
            (path.clone(), stamp)
        })
        .collect()
}

/// Serializes reloads. The file watcher, SIGHUP handling, and the rules
/// updater can all reload at once; without this, a snapshot built before the
/// winner's write could be stored last and leave stale rules active.
static RELOAD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn reload(
    path: &Path,
    config: &Snapshot<CompiledConfig>,
    metrics: &Metrics,
    disable_protection: bool,
) -> Option<Vec<PathBuf>> {
    reload_with_sandbox(path, config, metrics, disable_protection, None, true)
}

/// Reload with a single-pass sandbox preflight executed **inside**
/// `lock_reload()`, eliminating TOCTOU and double YAML parsing.
///
/// When `force` is `false` (periodic polling), an edit whose source stamps
/// match the previous rejected attempt is skipped without logging or bumping
/// `ReloadFailure` again; explicit `SIGHUP` passes `force = true`.
pub fn reload_with_sandbox(
    path: &Path,
    config: &Snapshot<CompiledConfig>,
    metrics: &Metrics,
    disable_protection: bool,
    sandbox: Option<&ActiveSandbox>,
    force: bool,
) -> Option<Vec<PathBuf>> {
    let _serialized = lock_reload();
    let main_abs = absolute(path);
    let current_sources = source_paths(&main_abs, &config.load());
    let candidate_stamps = source_stamps(&current_sources);
    if !force && rejected_stamps().is_some_and(|rejected| rejected == candidate_stamps) {
        return None;
    }

    let main_stamp = file_stamp(&main_abs);
    let prior_overrides = config
        .load()
        .overrides_file
        .as_ref()
        .map(|file| absolute(file));
    let prior_overrides_stamp = prior_overrides.as_deref().map(file_stamp);
    let prior_rules = config.load().rules_file.as_ref().map(|file| absolute(file));
    let prior_rules_stamp = prior_rules.as_deref().map(file_stamp);

    let prepared = match PreparedSpec::read(path) {
        Ok(prepared) => prepared,
        Err(err) => {
            record_rejected_stamps(candidate_stamps);
            metrics.record_operation(crate::console::measurements::Operation::ReloadFailure);
            error!(error = %err, "configuration reload failed; keeping previous configuration");
            return None;
        }
    };

    if let Some(active) = sandbox {
        match prepared.sandbox_inputs() {
            Ok(inputs) => {
                if let Err(error) = active.check_proxy_reload(&inputs) {
                    record_rejected_stamps(candidate_stamps);
                    metrics
                        .record_operation(crate::console::measurements::Operation::ReloadFailure);
                    error!(error = %error, "configuration reload rejected by sandbox policy");
                    return None;
                }
            }
            Err(error) => {
                record_rejected_stamps(candidate_stamps);
                metrics.record_operation(crate::console::measurements::Operation::ReloadFailure);
                error!(error = %error, "configuration reload failed; keeping previous configuration");
                return None;
            }
        }
    }

    match prepared.compile_for_reload() {
        Ok(new_config) => {
            if let Some(rules_file) = new_config.rules_file.as_deref()
                && let Some(ts) = rules_update::read_last_success(rules_file)
            {
                metrics.record_rules_last_success(ts);
            }
            let sources = source_paths(path, &new_config);
            let mut stamps = source_stamps(&sources);
            stamps.insert(main_abs, main_stamp);
            if let (Some(overrides), Some(stamp)) = (prior_overrides, prior_overrides_stamp)
                && stamps.contains_key(&overrides)
            {
                stamps.insert(overrides, stamp);
            }
            if let (Some(rules), Some(stamp)) = (prior_rules, prior_rules_stamp)
                && stamps.contains_key(&rules)
            {
                stamps.insert(rules, stamp);
            }
            install_with_stamps(
                path,
                new_config,
                config,
                disable_protection,
                Some(stamps),
                metrics,
            )
        }
        Err(err) => {
            record_rejected_stamps(candidate_stamps);
            metrics.record_operation(crate::console::measurements::Operation::ReloadFailure);
            error!(error = %err, "configuration reload failed; keeping previous configuration");
            None
        }
    }
}

/// Install a configuration that was already parsed and compiled — the rules
/// updater validates the candidate before writing it, so re-reading and
/// recompiling the same files here would repeat that work.
pub fn apply(
    path: &Path,
    new_config: CompiledConfig,
    config: &Snapshot<CompiledConfig>,
    metrics: &Metrics,
    disable_protection: bool,
) -> Option<Vec<PathBuf>> {
    let _serialized = lock_reload();
    install_with_stamps(path, new_config, config, disable_protection, None, metrics)
}

fn install_with_stamps(
    path: &Path,
    mut new_config: CompiledConfig,
    config: &Snapshot<CompiledConfig>,
    disable_protection: bool,
    stamps: Option<Stamps>,
    metrics: &Metrics,
) -> Option<Vec<PathBuf>> {
    if disable_protection {
        new_config.protection.enabled = false;
    }
    let (active_listen, active_tls, active_http3, active_admin) = {
        let current = config.load();
        if let Err(reason) = new_config
            .decoys
            .adopt_runtime(&current.decoys, new_config.protection.enabled)
        {
            metrics.record_operation(crate::console::measurements::Operation::ReloadFailure);
            error!(
                reason,
                "cannot prepare decoy runtime; keeping previous configuration"
            );
            return None;
        }
        (
            current.listen,
            current.tls.clone(),
            current.http3,
            current.admin.clone(),
        )
    };
    if new_config.listen != active_listen {
        warn!(
            configured = %new_config.listen,
            active = %active_listen,
            "listen address changes require a restart; keeping the active listener"
        );
        new_config.listen = active_listen;
    }
    if new_config.tls != active_tls {
        warn!("TLS settings changes require a restart; keeping the active TLS configuration");
        new_config.tls = active_tls;
    }
    if new_config.http3 != active_http3 {
        warn!("HTTP/3 settings changes require a restart; keeping the active HTTP/3 configuration");
        new_config.http3 = active_http3;
    }
    if new_config.admin != active_admin {
        warn!("admin settings changes require a restart; keeping the active admin listener");
        new_config.admin = active_admin;
    }

    let sources = source_paths(path, &new_config);
    let categories = new_config.categories.len();
    let rules: usize = new_config
        .categories
        .iter()
        .map(|category| category.rules.len())
        .sum();
    let body_inspection_warning = new_config.body_inspection_warning();
    let detection_warning = new_config.detection_warning();
    let mode = new_config.mode();
    let allowed_hosts_warning = new_config.allowed_hosts_warning();
    let admin_access_warning = new_config.admin_access_warning();
    let decoy_warnings = new_config.decoy_warnings();
    let decoy_routes = new_config.decoy_routes();
    let decoy_summary = new_config.decoy_summary();
    metrics.observations.configure(&new_config);
    config.store(Arc::new(new_config));
    metrics.record_operation(crate::console::measurements::Operation::ReloadSuccess);
    // The snapshot is live: remember the stamps of the sources that were read
    // to build it so the watcher does not compile the same files again, while
    // any concurrent edit made during compilation still triggers a reload.
    match stamps {
        Some(stamps) => record_stamps_map(stamps),
        None => record_stamps(&sources),
    }
    if let Some(warning) = body_inspection_warning {
        warn!("{warning}");
    }
    if let Some(warning) = detection_warning {
        warn!("{warning}");
    }
    if let Some(warning) = allowed_hosts_warning {
        warn!("{warning}");
    }
    if let Some(warning) = admin_access_warning {
        warn!("{warning}");
    }
    for warning in decoy_warnings {
        warn!("{warning}");
    }
    if let Some(summary) = decoy_summary {
        info!("{summary}");
    }
    for route in decoy_routes {
        info!("{route}");
    }
    info!(
        categories,
        rules,
        mode = mode.as_str(),
        "configuration reloaded"
    );
    Some(sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn write(path: &Path, contents: &str) {
        std::fs::write(path, contents).expect("write config");
    }

    #[test]
    fn supplementary_reload_state_retains_the_active_catalog_after_failure() {
        let _stamps = lock_test_stamps();
        use crate::console::measurements::{AdditionalMeasurements, Operation};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kunato.yaml");
        write(
            &path,
            "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:8000\ncategories: []\n",
        );
        let config = Snapshot::new(config::load(&path).unwrap());
        let metrics = Metrics::new();
        assert!(reload(&path, &config, &metrics, false).is_some());
        let id = config.load().observation_id.clone();
        write(&path, "invalid: [");
        assert!(reload(&path, &config, &metrics, false).is_none());
        let packet = metrics.observations.snapshot(0).unwrap();
        let mut values = AdditionalMeasurements::measured();
        for bucket in &packet.buckets {
            values.merge(bucket.additional.as_ref().unwrap()).unwrap();
        }
        assert_eq!(values.operations[&Operation::ReloadSuccess], 1);
        assert_eq!(values.operations[&Operation::ReloadFailure], 1);
        let state = values.state.unwrap();
        assert_eq!(state.configuration_id, id);
        assert_eq!(state.rules, Some(0));
    }

    #[test]
    fn a_reload_records_the_stamps_it_applied() {
        let _stamps = lock_test_stamps();
        reset_applied_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kunato.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));
        let sources = reload(&path, &config, &Metrics::new(), false).expect("reload");
        assert_eq!(
            applied_stamps(),
            Some(source_stamps(&sources)),
            "the watcher must see the applied files as current"
        );
        reset_applied_stamps();
    }

    #[test]
    fn applying_a_compiled_configuration_records_its_stamps() {
        let _stamps = lock_test_stamps();
        reset_applied_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kunato.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));
        let compiled = config::parse("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n")
            .expect("compiled config");
        apply(&path, compiled, &config, &Metrics::new(), false).expect("apply");
        assert_eq!(
            applied_stamps(),
            Some(source_stamps(&source_paths(&path, &config.load()))),
            "an updater-driven apply must not be reloaded again by the watcher"
        );
        reset_applied_stamps();
    }

    #[test]
    fn reload_swaps_to_new_configuration() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:9090\nupstream: http://127.0.0.1:4000\nlimits: { max_body_bytes: 42 }\n",
        );
        reload(&path, &config, &Metrics::new(), false);

        let current = config.load();
        assert_eq!(current.limits.max_body_bytes, 42);
        assert_eq!(current.listen.port(), 8080);
    }

    #[test]
    fn watch_reloads_after_a_polled_change() {
        let _stamps = lock_test_stamps();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("rules.yaml");
            write(
                &path,
                "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
            );
            let config = Arc::new(Snapshot::new(config::load(&path).expect("initial config")));
            let (shutdown, shutdown_rx) = watch::channel(false);
            let watcher = tokio::spawn(watch(
                path.clone(),
                Arc::clone(&config),
                Arc::new(Metrics::new()),
                false,
                None,
                shutdown_rx,
            ));

            tokio::time::sleep(POLL_INTERVAL * 5).await;
            write(
                &path,
                "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits: { max_body_bytes: 42 }\n",
            );

            tokio::time::timeout(Duration::from_secs(2), async {
                while config.load().limits.max_body_bytes != 42 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("polled reload");

            let _ = shutdown.send(true);
            watcher.await.expect("watcher task");
        });
    }

    #[test]
    fn reload_updates_graphql_limits() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits: { graphql: { max_depth: 7, max_fields: 80 } }\n",
        );
        reload(&path, &config, &Metrics::new(), false);

        let current = config.load();
        assert_eq!(current.limits.graphql.max_depth, 7);
        assert_eq!(current.limits.graphql.max_fields, 80);
    }

    #[test]
    fn reload_keeps_the_previous_allowed_hosts_on_an_invalid_list() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nallowed_hosts: [example.com]\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));
        assert!(
            config
                .load()
                .allowed_hosts
                .as_ref()
                .expect("allowed hosts")
                .matches("example.com")
        );

        for invalid in ["allowed_hosts: []\n", "allowed_hosts:\n"] {
            write(
                &path,
                &format!("listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n{invalid}"),
            );
            assert!(reload(&path, &config, &Metrics::new(), false).is_none());
            assert!(
                config
                    .load()
                    .allowed_hosts
                    .as_ref()
                    .expect("previous allowed hosts")
                    .matches("example.com")
            );
        }

        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        assert!(reload(&path, &config, &Metrics::new(), false).is_some());
        assert!(config.load().allowed_hosts.is_none());
    }

    #[test]
    fn client_ip_reload_applies_valid_changes_and_keeps_previous_trust_on_error() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        let base = "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n";
        write(&path, base);
        let config = Snapshot::new(config::load(&path).expect("config"));
        let peer = "127.0.0.1:443".parse().expect("peer");
        let headers = http::HeaderMap::new();
        assert!(config.load().client_ip.resolve(peer, &headers).is_ok());
        write(
            &path,
            &format!("{base}client_ip: {{ trusted_proxies: [127.0.0.1] }}\n"),
        );
        assert!(reload(&path, &config, &Metrics::new(), false).is_some());
        assert!(config.load().client_ip.resolve(peer, &headers).is_err());
        write(
            &path,
            &format!("{base}client_ip: {{ trusted_proxies: [] }}\n"),
        );
        assert!(reload(&path, &config, &Metrics::new(), false).is_none());
        assert!(config.load().client_ip.resolve(peer, &headers).is_err());
        write(&path, base);
        assert!(reload(&path, &config, &Metrics::new(), false).is_some());
        assert!(config.load().client_ip.resolve(peer, &headers).is_ok());
    }

    #[test]
    fn reload_keeps_previous_configuration_on_error() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits: { max_body_bytes: 42 }\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(&path, "this is not: [valid\n");
        reload(&path, &config, &Metrics::new(), false);

        assert_eq!(config.load().limits.max_body_bytes, 42);
    }

    #[test]
    fn reload_recovers_after_a_rejected_duration() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits: { max_body_bytes: 42 }\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\ntimeouts: { header_read: 18446744073709551615h }\n",
        );
        assert!(reload(&path, &config, &Metrics::new(), false).is_none());
        assert_eq!(config.load().limits.max_body_bytes, 42);

        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nlimits: { max_body_bytes: 7 }\n",
        );
        assert!(reload(&path, &config, &Metrics::new(), false).is_some());
        assert_eq!(config.load().limits.max_body_bytes, 7);
    }

    #[test]
    fn reload_applies_disable_protection_override() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));
        assert!(config.load().protection.enabled);

        reload(&path, &config, &Metrics::new(), true);

        assert!(!config.load().protection.enabled);
    }

    #[test]
    fn reload_keeps_active_tls_settings() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
tls: { cert_file: old-cert.pem, key_file: old-key.pem }
",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
tls: { cert_file: new-cert.pem, key_file: new-key.pem }
",
        );
        reload(&path, &config, &Metrics::new(), false);

        let tls = config.load().tls.clone().expect("tls block");
        assert_eq!(
            tls.cert_file.as_deref(),
            Some(dir.path().join("old-cert.pem").as_path())
        );
    }

    #[test]
    fn reload_keeps_active_http3_settings() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
tls: { cert_file: cert.pem, key_file: key.pem }
http3: { enabled: true, listen: 127.0.0.1:443 }
",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
tls: { cert_file: cert.pem, key_file: key.pem }
http3: { enabled: false }
",
        );
        reload(&path, &config, &Metrics::new(), false);

        let http3 = config.load().http3;
        assert!(http3.enabled);
        assert_eq!(http3.listen.map(|addr| addr.port()), Some(443));
    }

    #[test]
    fn reload_keeps_active_admin_settings() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
admin: { enabled: true, listen: 127.0.0.1:9090 }
",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
admin: { enabled: true, listen: 127.0.0.1:9999 }
",
        );
        reload(&path, &config, &Metrics::new(), false);

        assert_eq!(config.load().admin.listen.port(), 9090);
    }

    #[test]
    fn reload_keeps_active_listen_address() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write(
            &path,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
        );
        let config = Snapshot::new(config::load(&path).expect("initial config"));

        write(
            &path,
            "listen: 127.0.0.1:9999\nupstream: http://127.0.0.1:3000\n",
        );
        reload(&path, &config, &Metrics::new(), false);

        assert_eq!(config.load().listen.port(), 8080);
    }

    #[test]
    fn reload_picks_up_rules_file_changes() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let rules = dir.path().join("rules.yaml");
        write(
            &rules,
            "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: catch-all
        match: { path: ^/ }
",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: rules.yaml
",
        );
        let config = Snapshot::new(config::load(&main).expect("initial config"));
        assert_eq!(config.load().categories.len(), 1);

        write(&rules, "categories: []\n");
        let sources = reload(&main, &config, &Metrics::new(), false).expect("reload");

        assert!(config.load().categories.is_empty());
        assert!(sources.iter().any(|path| path.ends_with("rules.yaml")));
    }

    #[test]
    fn reload_keeps_previous_configuration_when_rules_file_disappears() {
        let _stamps = lock_test_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let rules = dir.path().join("rules.yaml");
        write(
            &rules,
            "categories:
  - name: auto
    action: BLOCK
    rules:
      - name: catch-all
        match: { path: ^/ }
",
        );
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080
upstream: http://127.0.0.1:3000
rules_file: rules.yaml
",
        );
        let config = Snapshot::new(config::load(&main).expect("initial config"));

        std::fs::remove_file(&rules).expect("remove rules file");
        assert!(reload(&main, &config, &Metrics::new(), false).is_none());

        assert_eq!(config.load().categories.len(), 1);
    }

    #[test]
    fn sandbox_rejected_reload_records_failure_once_per_edit_until_forced() {
        let _stamps = lock_test_stamps();
        use std::sync::atomic::Ordering;

        reset_applied_stamps();
        let dir = tempfile::tempdir().expect("tempdir");
        let main = dir.path().join("kunato.yaml");
        write(
            &main,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\ncategories: []\n",
        );
        let prepared = PreparedSpec::read(&main).expect("read");
        let inputs = prepared.sandbox_inputs().expect("inputs");
        let active = ActiveSandbox::inactive(inputs.sandbox);
        let config = Snapshot::new(prepared.compile_full().expect("compile"));
        let metrics = Metrics::new();

        write(
            &main,
            "listen: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nsandbox: { mode: require }\ncategories: []\n",
        );
        // First non-forced poll rejects and increments ReloadFailure once.
        assert!(
            reload_with_sandbox(&main, &config, &metrics, false, Some(&active), false).is_none()
        );
        assert_eq!(metrics.reload_failure.load(Ordering::Relaxed), 1);

        // Second non-forced poll with identical stamps is suppressed (no log/metric spam).
        assert!(
            reload_with_sandbox(&main, &config, &metrics, false, Some(&active), false).is_none()
        );
        assert_eq!(metrics.reload_failure.load(Ordering::Relaxed), 1);

        // Explicit SIGHUP (`force = true`) re-evaluates and records another failure.
        assert!(
            reload_with_sandbox(&main, &config, &metrics, false, Some(&active), true).is_none()
        );
        assert_eq!(metrics.reload_failure.load(Ordering::Relaxed), 2);
    }
}
