#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use tempfile::TempDir;

const RULE_MATCH: &str = "2026-10-21T18:35:17+0900 host kunato[22992]: 2026-10-21T09:35:17.234772Z  INFO kunato::proxy::server: rule matched category=sql-injection rule=union-select action=\"BLOCK\" client=203.0.113.9 method=GET path=/search";
const OTHER_IP: &str = "2026-10-21T18:35:18+0900 host kunato[22992]: 2026-10-21T09:35:18.234772Z  INFO kunato::proxy::server: rule matched category=xss rule=script-tags action=\"BLOCK\" client=198.51.100.7 method=GET path=/comment";
const RATE_LIMIT: &str = "2026-10-21T18:35:19+0900 host kunato[22992]: 2026-10-21T09:35:19.234772Z  INFO kunato::proxy::server: rate limit exceeded event=\"protection.rate_limit\" client=203.0.113.9 peer=203.0.113.9:54321 status=429 retry_after_ms=250 suppressed=4 method=GET path=/search";
const DECOY_MIRAGE: &str = "2026-10-21T18:35:20+0900 host kunato[22992]: 2026-10-21T09:35:20.234772Z  INFO kunato::decoy::scan: decoy credential returned site=blog action=\"MIRAGE\" enforced=false client=203.0.113.9";
const DECOY_GRAVITY: &str = "2026-10-21T18:35:21+0900 host kunato[22992]: 2026-10-21T09:35:21.234772Z  INFO kunato::proxy::server: decoy gravity rate limit exceeded event=\"decoy.gravity\" client=203.0.113.9 status=429 enforced=true";
const WS_REQ_BLOCK: &str = "2026-10-21T18:35:22+0900 host kunato[22992]: 2026-10-21T09:35:22.234772Z  WARN kunato::proxy::websocket: WebSocket application payload blocked event=\"request.blocked\" client=203.0.113.44 peer=10.0.0.5:41234 method=GET path=/ws direction=client_to_server category=xss rule=script-tags action=\"BLOCK\" status=403 rate_limited=false";
const WS_RESP_BLOCK: &str = "2026-10-21T18:35:23+0900 host kunato[22992]: 2026-10-21T09:35:23.234772Z  WARN kunato::proxy::websocket: WebSocket response payload blocked event=\"response.blocked\" client=203.0.113.44 peer=10.0.0.5:41234 method=GET path=/ws direction=server_to_client category=response-leaks rule=private-key action=\"BLOCK\" status=403";
const WS_LOG_MATCH: &str = "2026-10-21T18:35:24+0900 host kunato[22992]: 2026-10-21T09:35:24.234772Z  WARN kunato::proxy::websocket: WebSocket application payload logged event=\"request.matched\" client=203.0.113.44 peer=10.0.0.5:41234 method=GET path=/ws direction=client_to_server category=sql-injection rule=union-select action=\"LOG\"";
const WS_JWT_REJECT: &str = "2026-10-21T18:35:25+0900 host kunato[22992]: 2026-10-21T09:35:25.234772Z  WARN kunato::proxy::websocket: WebSocket JWT policy violation event=\"request.rejected\" client=203.0.113.44 peer=10.0.0.5:41234 method=GET path=/ws category=jwt reason=alg-none status=400";
const WS_RATE_LIMIT: &str = "2026-10-21T18:35:26+0900 host kunato[22992]: 2026-10-21T09:35:26.234772Z  INFO kunato::proxy::websocket: WebSocket rate limit exceeded event=\"protection.rate_limit\" client=203.0.113.44 peer=10.0.0.5:41234 status=429 retry_after_ms=500 suppressed=0 limit_rps=10 method=GET path=/ws";

fn fake_journal(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.path().join("journalctl");
    fs::write(
        &path,
        format!(
            "#!/bin/sh\ncat <<'EOF_JOURNAL'\n{RULE_MATCH}\n{OTHER_IP}\n{RATE_LIMIT}\n{DECOY_MIRAGE}\n{DECOY_GRAVITY}\n{WS_REQ_BLOCK}\n{WS_RESP_BLOCK}\n{WS_LOG_MATCH}\n{WS_JWT_REJECT}\n{WS_RATE_LIMIT}\nEOF_JOURNAL\n"
        ),
    )
    .expect("write fake journalctl");
    let mut permissions = fs::metadata(&path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).expect("chmod");
    path
}

fn run_log(args: &[&str]) -> std::process::Output {
    let dir = TempDir::new().expect("temporary directory");
    let journal = fake_journal(&dir);
    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .arg("log")
        .arg("--journalctl")
        .arg(journal)
        .env("KUNATO_ALLOW_JOURNALCTL_OVERRIDE", "1")
        .args(args)
        .output()
        .expect("run kunato log");
    assert!(
        output.status.success(),
        "kunato log failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn filters_json_by_ip_and_attack() {
    let output = run_log(&[
        "--format",
        "json",
        "--ip",
        "203.0.113.9",
        "--attack",
        "sqli",
    ]);
    let lines: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["client"], "203.0.113.9");
    assert_eq!(lines[0]["attack"], "sql-injection");
    assert_eq!(lines[0]["event"], "block");
}

#[test]
fn filters_rate_limits_by_ip_and_status() {
    let output = run_log(&["--format", "json", "--ip", "203.0.113.9", "--status", "429"]);
    let lines: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["event"], "rate-limit");
    assert_eq!(lines[0]["status"], 429);
    assert_eq!(lines[0]["fields"]["suppressed"], "4");
    assert_eq!(lines[1]["event"], "rate-limit");
    assert_eq!(lines[1]["fields"]["event"], "decoy.gravity");
}

#[test]
fn filters_decoy_mirage_action() {
    let output = run_log(&["--format", "json", "--action", "MIRAGE"]);
    let lines: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["event"], "decoy");
    assert_eq!(lines[0]["action"], "MIRAGE");
}

#[test]
fn default_output_is_the_journal_line() {
    let output = run_log(&["--ip", "198.51.100.7"]);
    let text = String::from_utf8(output.stdout).expect("utf8");
    assert_eq!(text.lines().count(), 1);
    assert!(text.starts_with("2026-10-21T18:35:18+0900 host kunato[22992]:"));
    assert!(text.contains("client=198.51.100.7"));
}

#[test]
fn lists_attack_types_without_the_journal() {
    let dir = TempDir::new().expect("temporary directory");
    let missing = dir.path().join("does-not-exist");
    let output = Command::new(env!("CARGO_BIN_EXE_kunato"))
        .args(["log", "--list-attacks", "--journalctl"])
        .arg(missing)
        .output()
        .expect("run kunato log");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf8");
    assert!(text.contains("sql-injection"));
    assert!(text.contains("path-traversal"));
    assert!(text.contains("cve"));
}

#[test]
fn filters_websocket_structured_events_by_action_attack_peer_and_status() {
    let blocks = run_log(&[
        "--format",
        "json",
        "--peer-ip",
        "10.0.0.5",
        "--action",
        "BLOCK",
    ]);
    let block_lines: Vec<serde_json::Value> = String::from_utf8(blocks.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(block_lines.len(), 2);
    assert_eq!(block_lines[0]["event"], "block");
    assert_eq!(block_lines[0]["client"], "203.0.113.44");
    assert_eq!(block_lines[0]["attack"], "xss");
    assert_eq!(block_lines[1]["event"], "block");
    assert_eq!(block_lines[1]["attack"], "info-disclosure");

    let logged = run_log(&[
        "--format",
        "json",
        "--peer-ip",
        "10.0.0.5",
        "--action",
        "LOG",
    ]);
    let logged_lines: Vec<serde_json::Value> = String::from_utf8(logged.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(logged_lines.len(), 1);
    assert_eq!(logged_lines[0]["event"], "match");
    assert_eq!(logged_lines[0]["attack"], "sql-injection");

    let jwt = run_log(&[
        "--format",
        "json",
        "--ip",
        "203.0.113.44",
        "--attack",
        "jwt",
    ]);
    let jwt_lines: Vec<serde_json::Value> = String::from_utf8(jwt.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(jwt_lines.len(), 1);
    assert_eq!(jwt_lines[0]["event"], "reject");
    assert_eq!(jwt_lines[0]["status"], 400);

    let limited = run_log(&[
        "--format",
        "json",
        "--peer-ip",
        "10.0.0.5",
        "--status",
        "429",
    ]);
    let limited_lines: Vec<serde_json::Value> = String::from_utf8(limited.stdout)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(limited_lines.len(), 1);
    assert_eq!(limited_lines[0]["event"], "rate-limit");
    assert_eq!(limited_lines[0]["status"], 429);
}
