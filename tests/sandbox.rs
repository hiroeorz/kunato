//! Startup coverage for the default in-process sandbox.
//!
//! The policy/ABI unit tests cannot install Landlock in the test harness. This
//! test starts the real binary with no `sandbox` block, so omission must mean
//! `mode: auto`, and verifies that the proxy reaches its normal startup line.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn binary_starts_with_sandbox_omitted() {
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
    assert!(
        observed.iter().any(|line| line.contains("sandbox")),
        "startup did not report the sandbox state:\n{}",
        observed.join("\n")
    );
}
