use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::watch;
use tracing::{error, info, warn};

use kunato::acme::AcmeService;
use kunato::admin::AdminServer;
use kunato::cli::{Cli, Command, EdrArgs, InitArgs, UpdateRulesArgs};
use kunato::config::watcher;
use kunato::config::{self, CompiledConfig, PreparedSpec, SandboxSpec};
use kunato::console::server::ConsoleServer;
use kunato::error::Error;
use kunato::metrics::Metrics;
use kunato::proxy::server::{PreparedProxySockets, Server};
use kunato::rules_update::{self, UpdateOutcome};
use kunato::sandbox::{ActiveSandbox, SandboxPlan, SandboxProbe, SandboxReport};
use kunato::snapshot::Snapshot;
use kunato::telemetry;
use kunato::tls_roots;

fn main() -> ExitCode {
    let cli = Cli::parse();

    if let Err(err) = telemetry::init(cli.log_level.as_deref(), cli.log_format) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }

    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("{err}");
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(mut cli: Cli) -> Result<(), Error> {
    if let Some(command) = cli.command.take() {
        return run_command(cli, command);
    }
    if cli.validate {
        return validate_configuration(&cli.config);
    }
    run_server(cli)
}

fn run_command(cli: Cli, command: Command) -> Result<(), Error> {
    match command {
        Command::Init(args) => run_init(&args),
        Command::Validate => validate_configuration(&cli.config),
        Command::UpdateRules(args) => run_update_rules(&cli.config, args),
        Command::Upgrade(args) => block_on(kunato::upgrade::run(args)),
        Command::Log(args) => block_on(kunato::logs::run(*args)),
        Command::Metrics(args) => block_on(kunato::admin_client::run(args)),
        Command::Maintenance(args) => block_on(kunato::admin_client::run_maintenance(args)),
        Command::AdminAccess(args) => block_on(kunato::admin_client::run_admin_access(args)),
        Command::Console => run_console(&cli.config),
        Command::Edr(args) => run_edr(&cli.config, *args),
        Command::Banner(args) => kunato::banner::run(args),
    }
}

fn validate_configuration(path: &std::path::Path) -> Result<(), Error> {
    let prepared = PreparedSpec::read(path)?;
    let inputs = prepared.sandbox_inputs()?;
    let config = prepared.compile_full()?;
    warn_configuration(&config);

    let probe = SandboxProbe::detect();
    let proxy_plan = SandboxPlan::for_proxy(&inputs).map_err(sandbox_error)?;
    let console_plan = if inputs.console.enabled {
        let rdap_ports = if inputs.console.rdap_enabled {
            kunato::console::rdap::bootstrap_ports()
        } else {
            Vec::new()
        };
        Some(SandboxPlan::for_console(&inputs, &rdap_ports).map_err(sandbox_error)?)
    } else {
        None
    };
    let updater_plan = if inputs.rules_update.enabled {
        Some(SandboxPlan::for_rules_updater(&inputs, false).map_err(sandbox_error)?)
    } else {
        None
    };

    println!("configuration OK: {}", path.display());
    let abi_label = probe
        .landlock_abi
        .map_or_else(|| "none".to_owned(), |abi| format!("abi{abi}"));
    let seccomp_label = if probe.seccomp_available {
        "available"
    } else {
        "unavailable"
    };
    println!(
        "sandbox: mode={} network={} landlock={abi_label} (fs={}, net={}, scope={}) seccomp={} ({seccomp_label})",
        inputs.sandbox.mode.as_str(),
        inputs.sandbox.network.as_str(),
        yes_no(probe.landlock_abi.is_some()),
        yes_no(probe.supports_net()),
        yes_no(probe.supports_scope()),
        inputs.sandbox.seccomp.resolve().as_str(),
    );
    if let Some(error) = &probe.landlock_error {
        println!("sandbox note: {error}");
    }
    print_plan_summary("proxy", &proxy_plan);
    if let Some(plan) = &console_plan {
        print_plan_summary("console", plan);
    }
    if let Some(plan) = &updater_plan {
        print_plan_summary("rules-updater", plan);
    }

    probe
        .check_requirements(inputs.sandbox)
        .map_err(sandbox_error)?;
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn print_plan_summary(label: &str, plan: &SandboxPlan) {
    let summary = plan.stage2_summary();
    println!(
        "sandbox[{label}]: stage2 read_dirs={} read_files={} write_dirs={} bind_ports={:?} connect_ports={:?} dns={}",
        summary.read_dirs,
        summary.read_files,
        summary.write_dirs,
        summary.bind_tcp_ports,
        summary.connect_tcp_ports,
        yes_no(summary.needs_dns),
    );
}

fn run_server(cli: Cli) -> Result<(), Error> {
    let prepared = PreparedSpec::read(&cli.config)?;
    let inputs = prepared.sandbox_inputs()?;
    let plan = SandboxPlan::for_proxy(&inputs).map_err(sandbox_error)?;
    let stage1 = plan.enter_stage1().map_err(sandbox_error)?;

    // Stage 1: single-threaded synchronous compilation, one-shot TLS/CA load,
    // and socket binding before dropping capabilities and locking Stage 2.
    let mut initial = prepared.compile_full()?;
    warn_configuration(&initial);

    #[cfg(unix)]
    {
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            warn!(
                "running as root; the systemd unit runs kunato as the unprivileged `kunato` \
                 user with service hardening"
            );
        }
    }

    if cli.disable_protection {
        warn!("DoS/DDoS protection disabled by --disable-protection");
        initial.protection.enabled = false;
        for warning in initial.decoy_warnings() {
            warn!("{warning}");
        }
    }

    let prepared_proxy = Server::prepare_sync(&initial)?;
    let admin_listener = if initial.admin.enabled {
        match AdminServer::bind_std(&initial.admin) {
            Ok(listener) => Some(listener),
            Err(err) => {
                warn!(
                    error = %err,
                    "failed to start admin listener; metrics, maintenance, and administrative \
                     access controls unavailable, and administrative functions stay closed"
                );
                None
            }
        }
    } else {
        None
    };
    let acme_roots = initial
        .tls
        .as_ref()
        .and_then(|tls| tls.acme.as_ref())
        .map(|_| tls_roots::load_native_roots("acme"));
    let initial_rules_last_success = initial
        .rules_file
        .as_deref()
        .and_then(rules_update::read_last_success);

    let (report, active) = stage1.lock_stage2().map_err(sandbox_error)?;
    log_sandbox(&report);

    let runtime = build_runtime()?;
    runtime.block_on(run_server_async(
        cli,
        initial,
        prepared_proxy,
        admin_listener,
        acme_roots,
        initial_rules_last_success,
        Arc::new(active),
    ))
}

async fn run_server_async(
    cli: Cli,
    initial: CompiledConfig,
    prepared_proxy: PreparedProxySockets,
    admin_listener: Option<std::net::TcpListener>,
    acme_roots: Option<Arc<rustls::RootCertStore>>,
    initial_rules_last_success: Option<u64>,
    sandbox: Arc<ActiveSandbox>,
) -> Result<(), Error> {
    let admin_config = initial.admin.clone();
    let acme_spec = initial.tls.as_ref().and_then(|tls| tls.acme.clone());
    let config = Arc::new(Snapshot::new(initial));
    let metrics = Arc::new(Metrics::new());
    if let Some(ts) = initial_rules_last_success {
        metrics.record_rules_last_success(ts);
    }

    if admin_config.enabled {
        let compiled = config.load();
        if admin_overlaps_upstream(&compiled.upstream, compiled.admin.listen) {
            warn!(
                upstream = %compiled.upstream.authority(),
                admin = %compiled.admin.listen,
                "upstream targets the admin listener; remote requests could reach metrics and maintenance controls"
            );
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let acme = match &acme_spec {
        Some(settings) => {
            let roots = acme_roots.unwrap_or_else(|| Arc::new(rustls::RootCertStore::empty()));
            Some(
                AcmeService::start_with_roots(
                    settings,
                    roots,
                    metrics.clone(),
                    shutdown_rx.clone(),
                )
                .await?,
            )
        }
        None => None,
    };

    let server = Server::from_prepared(
        prepared_proxy,
        config.clone(),
        metrics.clone(),
        acme.as_ref(),
    )?;
    let protection = server.protection();
    let maintenance = server.maintenance();
    let admin_access = server.admin_access();
    info!(
        addr = %server.local_addr()?,
        config = %cli.config.display(),
        mode = config.load().mode().as_str(),
        "kunato started"
    );

    let server_task = tokio::spawn(server.run(shutdown_rx.clone()));
    let watcher_task = tokio::spawn(watcher::watch(
        cli.config.clone(),
        config.clone(),
        metrics.clone(),
        cli.disable_protection,
        Some(Arc::clone(&sandbox)),
        shutdown_rx.clone(),
    ));

    let admin_task = match admin_listener {
        Some(listener) => match AdminServer::from_listener(
            listener,
            config.clone(),
            metrics.clone(),
            protection,
            maintenance,
            admin_access,
        ) {
            Ok(admin) => {
                info!(addr = %admin.local_addr()?, "admin listening");
                Some(tokio::spawn(admin.run(shutdown_rx.clone())))
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "failed to start admin listener; metrics, maintenance, and administrative \
                     access controls unavailable, and administrative functions stay closed"
                );
                None
            }
        },
        None => None,
    };

    #[cfg(unix)]
    spawn_sighup_reload(
        cli.config.clone(),
        config.clone(),
        metrics.clone(),
        cli.disable_protection,
        sandbox,
    );

    wait_for_shutdown_signal().await?;
    info!("shutdown signal received");

    let _ = shutdown_tx.send(true);

    match server_task.await {
        Ok(()) => info!("shutdown complete"),
        Err(err) => error!(error = %err, "server task failed"),
    }
    let _ = watcher_task.await;
    if let Some(admin_task) = admin_task {
        let _ = admin_task.await;
    }
    if let Some(acme) = acme {
        let _ = acme.into_driver().await;
    }

    Ok(())
}

fn run_console(config_path: &std::path::Path) -> Result<(), Error> {
    let prepared = PreparedSpec::read(config_path)?;
    if !prepared.console_enabled() {
        info!(
            config = %config_path.display(),
            "console is disabled by configuration; nothing to do"
        );
        return Ok(());
    }
    if !prepared.admin_enabled() {
        warn!(
            config = %config_path.display(),
            "console needs the loopback admin listener but admin.enabled is false; nothing to do"
        );
        return Ok(());
    }

    let inputs = prepared.sandbox_inputs()?;
    let rdap_ports = if inputs.console.rdap_enabled {
        kunato::console::rdap::bootstrap_ports()
    } else {
        Vec::new()
    };
    let plan = SandboxPlan::for_console(&inputs, &rdap_ports).map_err(sandbox_error)?;
    let stage1 = plan.enter_stage1().map_err(sandbox_error)?;

    // Stage 1: load settings, GeoIP, ASN DB, console auth token, initial TLS,
    // native CA roots (for RDAP), and bind the listening socket synchronously.
    let loaded = prepared.compile_settings()?;
    let prepared_server = ConsoleServer::prepare_sync(&loaded.console)?;

    let (report, _active) = stage1.lock_stage2().map_err(sandbox_error)?;
    log_sandbox(&report);

    let runtime = build_runtime()?;
    runtime.block_on(kunato::console::runtime::run_prepared(
        config_path,
        loaded.console,
        loaded.geoip,
        prepared_server,
    ))
}

fn run_edr(config_path: &std::path::Path, args: EdrArgs) -> Result<(), Error> {
    if !args.database.exists() {
        return kunato::edr::run(args);
    }
    let spec = match PreparedSpec::read(config_path) {
        Ok(prepared) => prepared.validated_sandbox()?,
        Err(Error::ConfigRead { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            SandboxSpec::default()
        }
        Err(error) => return Err(error),
    };
    let plan = SandboxPlan::for_edr(&args.database, spec).map_err(sandbox_error)?;
    let stage1 = plan.enter_stage1().map_err(sandbox_error)?;
    let (report, _active) = stage1.lock_stage2().map_err(sandbox_error)?;
    log_sandbox(&report);
    kunato::edr::run(args)
}

fn build_runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| Error::Message(format!("failed to start async runtime: {error}")))
}

fn block_on<F>(future: F) -> Result<(), Error>
where
    F: std::future::Future<Output = Result<(), Error>>,
{
    build_runtime()?.block_on(future)
}

fn sandbox_error(error: kunato::sandbox::SandboxError) -> Error {
    Error::Sandbox(error.to_string())
}

fn log_sandbox(report: &SandboxReport) {
    let profile = report.profile.as_str();
    let landlock_abi = report
        .landlock_abi
        .map_or_else(|| "none".to_owned(), |abi| abi.to_string());
    let seccomp = report.seccomp_mode.map_or("none", |mode| mode.as_str());
    let bind_ports = format!("{:?}", report.summary.bind_tcp_ports);
    let connect_ports = format!("{:?}", report.summary.connect_tcp_ports);
    if report.active_mechanisms() > 0 {
        info!(
            profile,
            mode = report.mode.as_str(),
            landlock_abi = %landlock_abi,
            landlock_net = report.landlock_net,
            landlock_scope = report.landlock_scope,
            seccomp,
            caps_dropped = report.caps_dropped,
            read_dirs = report.summary.read_dirs,
            read_files = report.summary.read_files,
            write_dirs = report.summary.write_dirs,
            bind_ports = %bind_ports,
            connect_ports = %connect_ports,
            "sandbox active"
        );
    } else {
        warn!(
            profile,
            mode = report.mode.as_str(),
            "in-process sandbox inactive"
        );
    }
    for warning in &report.warnings {
        warn!(profile, "{warning}");
    }
}

fn warn_configuration(config: &CompiledConfig) {
    if let Some(summary) = config.decoy_summary() {
        info!("{summary}");
    }
    for route in config.decoy_routes() {
        info!("{route}");
    }
    if let Some(warning) = config.detection_warning() {
        warn!("{warning}");
    }
    for warning in config.decoy_warnings() {
        warn!("{warning}");
    }
    if let Some(warning) = config.body_inspection_warning() {
        warn!("{warning}");
    }
    if let Some(warning) = config.allowed_hosts_warning() {
        warn!("{warning}");
    }
    if let Some(warning) = config.admin_access_warning() {
        warn!("{warning}");
    }
    if let Some(warning) = config.console_warning() {
        warn!("{warning}");
    }
}

/// Whether the configured upstream authority is the admin listener itself.
/// Only literal IPs and `localhost` can be decided at startup; a hostname that
/// resolves to the admin socket is deployment-dependent.
fn admin_overlaps_upstream(upstream: &config::Upstream, admin: SocketAddr) -> bool {
    let Ok(uri) = format!("http://{}", upstream.authority()).parse::<http::Uri>() else {
        return false;
    };
    let Some(host) = uri.host() else {
        return false;
    };
    let port = uri.port_u16().unwrap_or(80);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return SocketAddr::new(ip, port) == admin;
    }
    host.eq_ignore_ascii_case("localhost") && admin.ip().is_loopback() && port == admin.port()
}

fn run_init(args: &InitArgs) -> Result<(), Error> {
    let text = args.render()?;
    config::parse(&text)
        .map_err(|err| Error::Message(format!("generated configuration is invalid: {err}")))?;
    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    write_config_atomic(&args.output, &text, args.force)?;
    println!("wrote {}", args.output.display());
    if args.allowed_hosts.is_empty() && args.acme_domains.is_empty() {
        println!(
            "note: allowed_hosts is not set; any Host header is accepted. Add the names \
             clients use to enable host checking."
        );
    }

    let rules_file = args.rules_file.as_path();
    if !rules_file.exists() {
        write_starter_rules(rules_file, "Managed rule set; replaced by rules_update.\n")?;
        println!("wrote {}", rules_file.display());
    }
    if let Some(overrides_file) = &args.overrides_file
        && !overrides_file.exists()
    {
        write_starter_rules(
            overrides_file,
            "Local overrides, evaluated before every other rule source.\n\
             # disabled_rules: [rule-name]\n",
        )?;
        println!("wrote {}", overrides_file.display());
    }
    Ok(())
}

/// Write the generated configuration without following a planted symlink.
///
/// `kunato init` may run as root in a directory the service user can write, so
/// the output path is inspected with `symlink_metadata` (never `exists`+write,
/// which follows a dangling link) and the contents go to a `create_new` temp
/// file that is fsynced and renamed over the path.
fn write_config_atomic(path: &std::path::Path, text: &str, force: bool) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(Error::Message(format!(
                "refusing to replace non-regular file `{}`",
                path.display()
            )));
        }
        Ok(_) if !force => {
            return Err(Error::Message(format!(
                "`{}` already exists; pass --force to overwrite",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut created = None;
    for attempt in 0..8u32 {
        let candidate = parent.join(format!(".kunato-init-{}-{attempt}.tmp", std::process::id()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&candidate)
        {
            Ok(file) => {
                created = Some((candidate, file));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    let Some((temp, mut file)) = created else {
        return Err(Error::Message(format!(
            "could not create a temporary file next to `{}`",
            path.display()
        )));
    };
    let written = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(err.into());
    }
    if let Ok(directory) = std::fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn write_starter_rules(path: &std::path::Path, header: &str) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    // The state directory belongs to the service user. A planted symlink must
    // not make root create or truncate a file outside it; `create_new` also
    // refuses a path that appeared between the caller's existence check and
    // this open.
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && !metadata.is_file()
    {
        return Err(Error::Message(format!(
            "refusing to replace non-regular file `{}`",
            path.display()
        )));
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(path)?;
    file.write_all(format!("# {header}\ncategories: []\n").as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn run_update_rules(config_path: &std::path::Path, args: UpdateRulesArgs) -> Result<(), Error> {
    let prepared = PreparedSpec::read(config_path)?;
    let inputs = prepared.sandbox_inputs()?;
    if args.due && !inputs.rules_update.enabled {
        info!(
            config = %config_path.display(),
            "rules_update is disabled by configuration; nothing to do"
        );
        return Ok(());
    }
    #[cfg(unix)]
    let is_root = unsafe { libc::geteuid() } == 0;
    #[cfg(not(unix))]
    let is_root = false;

    let plan = SandboxPlan::for_rules_updater(&inputs, is_root).map_err(sandbox_error)?;
    let stage1 = plan.enter_stage1().map_err(sandbox_error)?;

    let loaded = prepared.compile_settings()?;
    let Some(rules_file) = loaded.rules_file.clone() else {
        return Err(Error::Message(format!(
            "`{}` does not configure `rules_file`",
            config_path.display()
        )));
    };
    if !loaded.rules_update.enabled {
        return Err(Error::Message(format!(
            "`{}` does not enable `rules_update`",
            config_path.display()
        )));
    }
    let roots = if inputs.rules_update.needs_tls_roots {
        tls_roots::load_native_roots("rules_update")
    } else {
        Arc::new(rustls::RootCertStore::empty())
    };

    let (report, _active) = stage1.lock_stage2().map_err(sandbox_error)?;
    log_sandbox(&report);

    let state_file = rules_update::state_path(&rules_file);
    let runtime = build_runtime()?;
    let outcome = runtime.block_on(async {
        if args.due {
            rules_update::update_due_with_roots(
                config_path,
                &loaded.rules_update,
                &rules_file,
                &state_file,
                roots,
            )
            .await
        } else {
            rules_update::update_once_with_roots(
                config_path,
                &loaded.rules_update,
                &rules_file,
                &state_file,
                roots,
            )
            .await
        }
    })?;
    match outcome {
        UpdateOutcome::Updated => println!("rules updated: {}", rules_file.display()),
        UpdateOutcome::NotModified => println!("rules are up to date: {}", rules_file.display()),
        UpdateOutcome::NotDue => info!(path = %rules_file.display(), "rules update not due yet"),
    }
    Ok(())
}

#[cfg(unix)]
fn spawn_sighup_reload(
    path: std::path::PathBuf,
    config: Arc<Snapshot<CompiledConfig>>,
    metrics: Arc<Metrics>,
    disable_protection: bool,
    sandbox: Arc<ActiveSandbox>,
) {
    tokio::spawn(async move {
        let Ok(mut sighup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        else {
            return;
        };
        while sighup.recv().await.is_some() {
            info!("SIGHUP received, reloading configuration");
            let reload_path = path.clone();
            let reload_config = Arc::clone(&config);
            let reload_metrics = Arc::clone(&metrics);
            let reload_sandbox = Arc::clone(&sandbox);
            if let Err(err) = tokio::task::spawn_blocking(move || {
                watcher::reload_with_sandbox(
                    &reload_path,
                    &reload_config,
                    &reload_metrics,
                    disable_protection,
                    Some(reload_sandbox.as_ref()),
                    true,
                );
            })
            .await
            {
                tracing::error!(error = %err, "configuration reload task failed");
            }
        }
    });
}

async fn wait_for_shutdown_signal() -> Result<(), Error> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result?,
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_rules_refuse_a_planted_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").expect("seed victim");
        let path = dir.path().join("rules.yaml");
        std::os::unix::fs::symlink(&victim, &path).expect("symlink");

        assert!(write_starter_rules(&path, "header").is_err());
        assert_eq!(std::fs::read(&victim).expect("victim read"), b"victim");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn init_refuses_to_follow_a_symlinked_output() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"victim").expect("seed victim");
        let path = dir.path().join("config.yaml");
        std::os::unix::fs::symlink(&victim, &path).expect("symlink");

        assert!(write_config_atomic(&path, "listen: 127.0.0.1:0\n", true).is_err());
        assert_eq!(std::fs::read(&victim).expect("victim read"), b"victim");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn init_refuses_a_dangling_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.yaml");
        let missing = dir.path().join("missing");
        std::os::unix::fs::symlink(&missing, &path).expect("symlink");

        assert!(write_config_atomic(&path, "content", true).is_err());
        assert!(!missing.exists(), "the link target must not be created");
    }

    #[test]
    fn init_overwrites_a_regular_file_only_with_force() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, b"old").expect("seed");

        assert!(write_config_atomic(&path, "new", false).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"old");

        write_config_atomic(&path, "new", true).expect("replace");
        assert_eq!(std::fs::read(&path).expect("read"), b"new");
        assert_eq!(
            std::fs::read_dir(&dir)
                .expect("entries")
                .filter_map(Result::ok)
                .count(),
            1,
            "no temporary file is left behind"
        );
    }

    #[test]
    fn init_creates_a_missing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.yaml");
        write_config_atomic(&path, "content", false).expect("write");
        assert_eq!(std::fs::read(&path).expect("read"), b"content");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_file()
        );
    }

    #[test]
    fn starter_rules_create_a_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rules.yaml");
        write_starter_rules(&path, "header").expect("starter write");
        assert!(
            std::fs::symlink_metadata(&path)
                .expect("metadata")
                .file_type()
                .is_file()
        );
        assert_eq!(
            std::fs::read(&path).expect("read"),
            b"# header\ncategories: []\n"
        );
    }
}
