//! Integration and child-process kernel enforcement tests for the two-stage
//! Landlock (ABI 1–6) and single-BPF seccomp sandbox.
//!
//! Uses `harness = false` so re-executed child processes start in `main()` with
//! strictly one thread (unlike `libtest`, which spawns a runner thread even
//! under `--test-threads=1`).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use kunato::sandbox::SandboxProbe;

fn main() {
    if let Ok(mode) = std::env::var("KUNATO_SANDBOX_CHILD") {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        match mode.as_str() {
            "proxy-denylist" => run_proxy_two_stage_enforcement("auto", "denylist"),
            "proxy-allowlist" => run_proxy_two_stage_enforcement("auto", "allowlist"),
            "proxy-require" => run_proxy_two_stage_enforcement("require", "auto"),
            "stage2-rejects-extra-thread" => run_stage2_rejects_extra_thread(),
            "console-allowlist" => run_console_two_stage_enforcement(),
            other => panic!("unknown KUNATO_SANDBOX_CHILD mode: {other}"),
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = mode;
        }
        return;
    }

    let tests: &[(&str, fn())] = &[
        (
            "binary_starts_with_sandbox_omitted_and_reports_active_when_supported",
            binary_starts_with_sandbox_omitted_and_reports_active_when_supported,
        ),
        (
            "validate_reports_sandbox_probe_and_enforces_network_require",
            validate_reports_sandbox_probe_and_enforces_network_require,
        ),
        (
            "inert_console_does_not_create_storage_dir_and_due_updater_exits_cleanly",
            inert_console_does_not_create_storage_dir_and_due_updater_exits_cleanly,
        ),
        (
            "edr_subcommand_runs_inside_offline_sandbox",
            edr_subcommand_runs_inside_offline_sandbox,
        ),
        (
            "edr_subcommand_fails_closed_on_invalid_or_contradictory_config",
            edr_subcommand_fails_closed_on_invalid_or_contradictory_config,
        ),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        (
            "child_process_enforces_two_stage_landlock_and_seccomp",
            child_process_enforces_two_stage_landlock_and_seccomp,
        ),
    ];

    let probe = SandboxProbe::detect();
    println!(
        "running {} sandbox integration tests (landlock_abi={:?}, seccomp={})",
        tests.len(),
        probe.landlock_abi,
        probe.seccomp_available
    );
    for (name, test_fn) in tests {
        test_fn();
        println!("test {name} ... ok");
    }
}

fn binary_starts_with_sandbox_omitted_and_reports_active_when_supported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("kunato.yaml");
    std::fs::write(
        &config,
        "listen: 127.0.0.1:0\n\
         upstream: http://127.0.0.1:1\n\
         admin: { enabled: false }\n\
         console: { enabled: false }\n\
         protection: { enabled: false }\n\
         rules_update: { enabled: false }\n\
         categories: []\n",
    )
    .expect("write config");

    let mut child = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn kunato");

    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let started = Instant::now();
    let mut observed = Vec::new();
    let mut reached_start = false;
    while started.elapsed() < Duration::from_secs(10) {
        match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                reached_start |= line.contains("kunato started");
                observed.push(line);
                if reached_start {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    assert!(
        reached_start,
        "kunato did not reach startup with an omitted sandbox block:\n{}",
        observed.join("\n")
    );

    let probe = SandboxProbe::detect();
    if probe.landlock_abi.is_some() || probe.seccomp_available {
        assert!(
            observed.iter().any(|line| line.contains("sandbox active")),
            "expected `sandbox active` when kernel supports Landlock/seccomp:\n{}",
            observed.join("\n")
        );
        assert!(
            !observed.iter().any(|line| line.contains("landlock_abi=0")),
            "landlock_abi must report `none` rather than `0` when unavailable:\n{}",
            observed.join("\n")
        );
        if std::path::Path::new("/proc/self/status").is_file() {
            assert!(
                !observed
                    .iter()
                    .any(|line| line.contains("cannot verify the thread count")),
                "stage2 thread-count verification must not warn when /proc/self/status is readable at startup:\n{}",
                observed.join("\n")
            );
        }
    } else {
        assert!(
            observed
                .iter()
                .any(|line| line.contains("in-process sandbox inactive")),
            "startup did not report inactive sandbox state:\n{}",
            observed.join("\n")
        );
    }
}

fn validate_reports_sandbox_probe_and_enforces_network_require() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("kunato.yaml");
    std::fs::write(
        &config,
        "listen: 127.0.0.1:0\n\
         upstream: http://127.0.0.1:3000\n\
         admin: { enabled: false }\n\
         console: { enabled: false }\n\
         rules_update: { enabled: false }\n\
         categories: []\n",
    )
    .expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("--validate")
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run validate");
    assert!(
        output.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("configuration OK:"), "{stdout}");
    assert!(stdout.contains("sandbox: mode=auto"), "{stdout}");
    assert!(stdout.contains("sandbox[proxy]: stage2"), "{stdout}");

    let net_req = dir.path().join("net-require.yaml");
    std::fs::write(
        &net_req,
        "listen: 127.0.0.1:0\n\
         upstream: http://127.0.0.1:3000\n\
         sandbox: { mode: auto, network: require }\n\
         admin: { enabled: false }\n\
         console: { enabled: false }\n\
         rules_update: { enabled: false }\n\
         categories: []\n",
    )
    .expect("write net-require config");
    let net_out = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("--validate")
        .arg("--config")
        .arg(&net_req)
        .output()
        .expect("run validate net-require");
    let probe = SandboxProbe::detect();
    assert_eq!(
        net_out.status.success(),
        probe.supports_net(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&net_out.stdout),
        String::from_utf8_lossy(&net_out.stderr)
    );
}

fn inert_console_does_not_create_storage_dir_and_due_updater_exits_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = dir.path().join("must-not-be-created");
    let config = dir.path().join("kunato.yaml");
    std::fs::write(
        &config,
        format!(
            "listen: 127.0.0.1:0\n\
             upstream: http://127.0.0.1:3000\n\
             admin: {{ enabled: false }}\n\
             console: {{ enabled: true, storage_dir: {} }}\n\
             rules_update: {{ enabled: false }}\n\
             categories: []\n",
            storage.display()
        ),
    )
    .expect("write config");

    let console_out = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("console")
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run console");
    assert!(
        console_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&console_out.stderr)
    );
    assert!(
        !storage.exists(),
        "inert console must exit before Stage 1 creates storage_dir"
    );

    let updater_out = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("update-rules")
        .arg("--due")
        .arg("--config")
        .arg(&config)
        .output()
        .expect("run update-rules --due");
    assert!(
        updater_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&updater_out.stderr)
    );
}

fn edr_subcommand_runs_inside_offline_sandbox() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage_dir = dir.path().join("console");
    let store = kunato::console::Store::open(kunato::console::StorageConfig::new(&storage_dir))
        .expect("open console store");
    drop(store);
    let db = storage_dir.join("history.sqlite3");

    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("edr")
        .arg("--database")
        .arg(&db)
        .arg("--config")
        .arg(dir.path().join("missing.yaml"))
        .output()
        .expect("run kunato edr");
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn edr_subcommand_fails_closed_on_invalid_or_contradictory_config() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage_dir = dir.path().join("console");
    let store = kunato::console::Store::open(kunato::console::StorageConfig::new(&storage_dir))
        .expect("open console store");
    drop(store);
    let db = storage_dir.join("history.sqlite3");

    // 1. Contradictory sandbox policy (`mode: off` + `network: require`) must fail closed.
    let contradictory = dir.path().join("contradictory.yaml");
    std::fs::write(
        &contradictory,
        "listen: 127.0.0.1:0\nupstream: http://127.0.0.1:8080\nsandbox:\n  mode: off\n  network: require\n",
    )
    .expect("write contradictory");
    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("edr")
        .arg("--database")
        .arg(&db)
        .arg("--config")
        .arg(&contradictory)
        .output()
        .expect("run kunato edr");
    assert!(
        !output.status.success(),
        "contradictory sandbox policy must fail closed in kunato edr"
    );

    // 2. Malformed YAML config must fail closed instead of silently falling back to `auto`.
    let malformed = dir.path().join("malformed.yaml");
    std::fs::write(&malformed, "sandbox: [\n").expect("write malformed");
    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("edr")
        .arg("--database")
        .arg(&db)
        .arg("--config")
        .arg(&malformed)
        .output()
        .expect("run kunato edr");
    assert!(
        !output.status.success(),
        "malformed config must fail closed in kunato edr"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn child_process_enforces_two_stage_landlock_and_seccomp() {
    let exe = std::env::current_exe().expect("current_exe");
    for child_mode in [
        "proxy-denylist",
        "proxy-allowlist",
        "proxy-require",
        "stage2-rejects-extra-thread",
        "console-allowlist",
    ] {
        // Parent owns the tempdir so cleanup runs unconfined after the child exits.
        let dir = tempfile::tempdir().expect("tempdir");
        let output = Command::new(&exe)
            .env("KUNATO_SANDBOX_CHILD", child_mode)
            .env("KUNATO_SANDBOX_TEST_DIR", dir.path())
            .output()
            .expect("spawn child test");
        assert!(
            output.status.success(),
            "child `{child_mode}` failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_proxy_two_stage_enforcement(sandbox_mode: &str, seccomp_mode: &str) {
    use std::ffi::CString;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::symlink;

    use kunato::config::PreparedSpec;
    use kunato::sandbox::SandboxPlan;

    let initial_probe = SandboxProbe::detect();
    if sandbox_mode == "require"
        && (initial_probe.landlock_abi.is_none() || !initial_probe.seccomp_available)
    {
        return;
    }

    let allowed_upstream = TcpListener::bind("127.0.0.1:0").expect("bind allowed");
    let allowed_port = allowed_upstream.local_addr().expect("addr").port();
    let forbidden_peer = TcpListener::bind("127.0.0.1:0").expect("bind forbidden");
    let forbidden_port = forbidden_peer.local_addr().expect("addr").port();

    let root = std::path::PathBuf::from(
        std::env::var_os("KUNATO_SANDBOX_TEST_DIR").expect("KUNATO_SANDBOX_TEST_DIR"),
    );
    let cfg_dir = root.join("etc");
    let tls_dir = root.join("tls");
    let rules_dir = root.join("rules");
    std::fs::create_dir_all(&cfg_dir).expect("cfg dir");
    std::fs::create_dir_all(&tls_dir).expect("tls dir");
    std::fs::create_dir_all(&rules_dir).expect("rules dir");

    let cert = tls_dir.join("cert.pem");
    let key = tls_dir.join("key.pem");
    let rules = rules_dir.join("rules.yaml");
    std::fs::write(&cert, "dummy-cert").expect("cert");
    std::fs::write(&key, "super-secret-key").expect("key");
    std::fs::write(&rules, "categories: []\n").expect("rules");

    let escape_link = cfg_dir.join("escape");
    symlink("/etc/passwd", &escape_link).expect("symlink");

    let cfg = cfg_dir.join("kunato.yaml");
    std::fs::write(
        &cfg,
        format!(
            "listen: 127.0.0.1:0\n\
             upstream: http://127.0.0.1:{allowed_port}\n\
             rules_file: {}\n\
             sandbox: {{ mode: {sandbox_mode}, network: auto, seccomp: {seccomp_mode} }}\n\
             tls: {{ cert_file: {}, key_file: {} }}\n\
             admin: {{ enabled: false }}\n\
             console: {{ enabled: false }}\n\
             rules_update: {{ enabled: false }}\n\
             categories: []\n",
            rules.display(),
            cert.display(),
            key.display(),
        ),
    )
    .expect("write cfg");

    let prepared = PreparedSpec::read(&cfg).expect("read prepared");
    let inputs = prepared.sandbox_inputs().expect("inputs");
    let plan = SandboxPlan::for_proxy(&inputs).expect("proxy plan");
    let stage1 = plan.enter_stage1().expect("enter stage1");

    // Stage 1 allows reading the one-shot manual TLS private key, config, and rules.
    assert_eq!(
        std::fs::read_to_string(&key).expect("stage1 reads key"),
        "super-secret-key"
    );
    assert!(std::fs::read_to_string(&cfg).is_ok());
    assert!(std::fs::read_to_string(&rules).is_ok());

    let probe = SandboxProbe::detect();
    if probe.landlock_abi.is_some() {
        assert_eq!(
            std::fs::File::open("/etc/passwd")
                .expect_err("stage1 must deny /etc/passwd")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        // `/proc` stays outside the Landlock ruleset in Stage 1; Stage 2 uses
        // the descriptor pre-opened before Stage 1.
        assert_eq!(
            std::fs::File::open("/proc/self/status")
                .expect_err("stage1 must deny opening /proc/self/status")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            std::fs::File::open(&escape_link)
                .expect_err("stage1 must deny symlink escape")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        // Proxy must NEVER be allowed to write to `rules/`.
        assert_eq!(
            std::fs::write(rules_dir.join("tamper.yaml"), "categories: []\n")
                .expect_err("proxy must be read-only on rules directory")
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    let (report, _active) = stage1.lock_stage2().expect("lock stage2");

    if probe.landlock_abi.is_some() {
        assert!(report.landlock_abi.is_some(), "expected Landlock active");
        // Stage 2 removes the manual TLS private key completely and keeps `/proc` denied.
        assert_eq!(
            std::fs::File::open(&key)
                .expect_err("stage2 must deny manual TLS key after init")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            std::fs::File::open("/proc/self/status")
                .expect_err("stage2 must deny opening /proc/self/status")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        // Config and rules directories remain readable.
        assert!(std::fs::read_to_string(&cfg).is_ok());
        assert!(std::fs::read_to_string(&rules).is_ok());

        // A thread spawned AFTER lock_stage2 inherits the Landlock domain.
        let key_clone = key.clone();
        let handle = std::thread::Builder::new()
            .name("worker-check".to_owned())
            .spawn(move || {
                assert_eq!(
                    std::fs::File::open("/etc/passwd")
                        .expect_err("worker must be denied /etc/passwd")
                        .raw_os_error(),
                    Some(libc::EACCES)
                );
                assert_eq!(
                    std::fs::File::open(&key_clone)
                        .expect_err("worker must be denied key.pem")
                        .raw_os_error(),
                    Some(libc::EACCES)
                );
            })
            .expect("spawn worker thread");
        handle.join().expect("join worker");
    }

    if unsafe { libc::geteuid() } != 0 {
        assert!(
            report.caps_dropped,
            "capabilities must be dropped for non-root"
        );
    }

    if probe.seccomp_available {
        assert!(report.seccomp_mode.is_some(), "expected seccomp active");
        assert_eq!(
            unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) },
            0,
            "process must not be dumpable"
        );
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        let bin = CString::new("/bin/true").expect("cstr");
        let argv = [bin.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        assert_eq!(
            unsafe { libc::execve(bin.as_ptr(), argv.as_ptr(), envp.as_ptr()) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        assert_eq!(
            unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM, 0) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, 1) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        if cfg!(target_env = "musl") {
            assert_eq!(
                unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) },
                -1
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }

        let mut pair = [-1i32; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    pair.as_mut_ptr(),
                )
            },
            0
        );
        unsafe {
            libc::close(pair[0]);
            libc::close(pair[1]);
        }

        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_eq!(mapped, libc::MAP_FAILED);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );

        assert_eq!(
            unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0usize, 0usize, 1u32) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, 0usize) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0);
        assert_eq!(unsafe { libc::listen(fd, 1) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        unsafe { libc::close(fd) };

        assert_eq!(
            unsafe { libc::syscall(libc::SYS_clone3, 0usize, 0usize) },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS)
        );
    }

    if report.landlock_net {
        assert!(TcpStream::connect(("127.0.0.1", allowed_port)).is_ok());
        assert_eq!(
            TcpStream::connect(("127.0.0.1", forbidden_port))
                .expect_err("unlisted TCP port must be denied")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            TcpListener::bind("127.0.0.1:0")
                .expect_err("new TCP bind must be denied in Stage 2")
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    if report.landlock_scope {
        let ppid = unsafe { libc::getppid() };
        if ppid > 1 {
            assert_eq!(unsafe { libc::kill(ppid, 0) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }

    // Verify a multi-threaded Tokio runtime boots and connects under this filter.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime under sandbox");
    rt.block_on(async {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", allowed_port))
            .await
            .expect("async connect allowed port");
        drop(stream);
    });
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_stage2_rejects_extra_thread() {
    use kunato::config::PreparedSpec;
    use kunato::sandbox::SandboxPlan;

    let probe = SandboxProbe::detect();
    if probe.landlock_abi.is_none() || !probe.seccomp_available {
        return;
    }

    let root = std::path::PathBuf::from(
        std::env::var_os("KUNATO_SANDBOX_TEST_DIR").expect("KUNATO_SANDBOX_TEST_DIR"),
    );
    let cfg = root.join("kunato.yaml");
    std::fs::write(
        &cfg,
        "listen: 127.0.0.1:0\n\
         upstream: http://127.0.0.1:1\n\
         sandbox: { mode: require, network: auto, seccomp: auto }\n\
         admin: { enabled: false }\n\
         console: { enabled: false }\n\
         rules_update: { enabled: false }\n\
         categories: []\n",
    )
    .expect("write cfg");

    let prepared = PreparedSpec::read(&cfg).expect("read prepared");
    let inputs = prepared.sandbox_inputs().expect("inputs");
    let plan = SandboxPlan::for_proxy(&inputs).expect("proxy plan");
    let stage1 = plan.enter_stage1().expect("enter stage1");

    // Confirm Stage 1 Landlock already blocks reopening `/proc/self/status`.
    assert_eq!(
        std::fs::File::open("/proc/self/status")
            .expect_err("stage1 must deny opening /proc/self/status")
            .raw_os_error(),
        Some(libc::EACCES)
    );

    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        ready_tx.send(()).expect("signal ready");
        let _ = stop_rx.recv();
    });
    ready_rx.recv().expect("wait for helper thread");

    let result = stage1.lock_stage2();
    let _ = stop_tx.send(());
    handle.join().expect("join helper thread");

    let err = match result {
        Ok(_) => panic!("stage2 must reject locking while a second thread exists"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("2 existing threads"),
        "unexpected stage2 error: {err}"
    );
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_console_two_stage_enforcement() {
    use std::os::unix::fs::PermissionsExt;

    use kunato::config::PreparedSpec;
    use kunato::console::{StorageConfig, Store};
    use kunato::sandbox::SandboxPlan;

    let root = std::path::PathBuf::from(
        std::env::var_os("KUNATO_SANDBOX_TEST_DIR").expect("KUNATO_SANDBOX_TEST_DIR"),
    );
    let etc_dir = root.join("etc");
    let storage_dir = root.join("console");
    std::fs::create_dir_all(&etc_dir).expect("etc dir");
    let sibling_secret = etc_dir.join("proxy-secret.yaml");
    std::fs::write(&sibling_secret, "top-secret").expect("secret");
    let token_file = etc_dir.join("console-token");
    std::fs::write(&token_file, format!("{}\n", "a".repeat(64))).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let cfg = etc_dir.join("kunato.yaml");
    std::fs::write(
        &cfg,
        format!(
            "listen: 127.0.0.1:0\n\
             upstream: http://127.0.0.1:3000\n\
             sandbox: {{ mode: auto, network: auto, seccomp: allowlist }}\n\
             admin: {{ enabled: true, listen: 127.0.0.1:19091 }}\n\
             console:\n  enabled: true\n  storage_dir: {}\n  auth:\n    enabled: true\n    token_file: {}\n  ip_info:\n    rdap: {{ enabled: false }}\n\
             categories: []\n",
            storage_dir.display(),
            token_file.display(),
        ),
    )
    .expect("write cfg");

    let prepared = PreparedSpec::read(&cfg).expect("read");
    let inputs = prepared.sandbox_inputs().expect("inputs");
    let plan = SandboxPlan::for_console(&inputs, &[]).expect("console plan");
    let stage1 = plan.enter_stage1().expect("enter stage1");

    let probe = SandboxProbe::detect();
    // Stage 1 reads `kunato.yaml` and existing external `console-token`, never sibling files!
    assert!(std::fs::read_to_string(&cfg).is_ok());
    assert!(std::fs::read_to_string(&token_file).is_ok());
    if probe.landlock_abi.is_some() {
        assert_eq!(
            std::fs::File::open(&sibling_secret)
                .expect_err("console Stage 1 must not expose token parent directory")
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    let (report, _active) = stage1.lock_stage2().expect("lock stage2");
    if probe.landlock_abi.is_some() {
        assert!(report.landlock_abi.is_some());
        // Stage 2 drops BOTH `kunato.yaml` and `console-token`.
        assert_eq!(
            std::fs::File::open(&cfg)
                .expect_err("console Stage 2 must deny kunato.yaml")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            std::fs::File::open(&token_file)
                .expect_err("console Stage 2 must deny console-token")
                .raw_os_error(),
            Some(libc::EACCES)
        );
        // Subdirectory creation inside `storage_dir` is denied (MAKE_DIR not granted).
        assert_eq!(
            std::fs::create_dir(storage_dir.join("sub"))
                .expect_err("MAKE_DIR must not be granted in Stage 2")
                .raw_os_error(),
            Some(libc::EACCES)
        );
    }

    // Real SQLite Store open + atomic rename inside `storage_dir` succeed under allowlist!
    let store = Store::open(StorageConfig::new(&storage_dir)).expect("open SQLite in Stage 2");
    drop(store);
    let tmp = storage_dir.join("edr-state.json.tmp");
    let dst = storage_dir.join("edr-state.json");
    std::fs::write(&tmp, b"{}").expect("write tmp");
    std::fs::rename(&tmp, &dst).expect("atomic rename in storage_dir");
    assert_eq!(std::fs::read(&dst).expect("read renamed"), b"{}");
}
