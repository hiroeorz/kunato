"""Prepare frozen inputs and run isolated, observable local WAF suites."""

import argparse
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import uuid
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit

from evidence import (USER_AGENT, judge_agentic, judge_availability, judge_ban_recovery,
                      judge_connect, judge_crs, judge_ffuf, judge_ffuf_behavior,
                      judge_gotestwaf, judge_h2, judge_h3, judge_backpressure,
                      judge_credential_stuffing, judge_exploit_canary, judge_global_auth,
                      judge_mutations, judge_scraping,
                      judge_load, judge_nuclei, judge_protocol,
                      judge_replay, judge_response_leaks, judge_restart, judge_slow, judge_sqlmap,
                      judge_websocket_lifecycle, judge_zap, judge_zap_workflow,
                      origin_response, read_jsonl, summarize,
                      validate_agentic, validate_cases, validate_ffuf_cases,
                      validate_mutations, validate_protocol, verify_origin)
from artex_lab import (ARTEX_MIN_GOAL_LEN, REASONING_EFFORTS, ArtexAPI, ArtexError,
                       model_metadata, normalize_reasoning_effort,
                       parse_setup_token, strix_model_settings,
                       strix_runtime_model_metadata, task_token_usage)
from artex_watch import resolve_watch_run, run_watch
from artex_html import export_timeline_html
from strix_watch import read_strix_token_usage
from multi_ip_relay import (
    DEFAULT_POOL_BASE,
    MAX_IP_POOL,
    ROTATION_MODES,
    IpRotator,
    MultiIpForwarder,
    build_ip_pool,
)
from fixtures.juice_shop import (
    DEFAULT_CUSTOMER_COUNT as JUICE_SHOP_DEFAULT_CUSTOMERS,
    NODE_ACCESS_LOG_SCRIPT as JUICE_SHOP_ACCESS_LOG_SCRIPT,
    NODE_SEED_SCRIPT as JUICE_SHOP_SEED_SCRIPT,
    build_seed_manifest as build_juice_shop_seed_manifest,
    detect_juice_shop_leak,
    generate_dummy_customers as generate_juice_shop_customers,
    sequelize_timestamp as juice_shop_timestamp,
    validate_customer_count as validate_juice_shop_customers,
)

ROOT = Path(__file__).resolve().parent.parent
LAB = ROOT / "lab"
WORK = ROOT / "target/security-lab"
PREPARED = WORK / "prepared"
COMMAND_JOURNAL = None

MANUAL_CONFIGS = {
    "rules-origin.yaml": {"fixture": "origin", "logs": ("origin", "kunato")},
    "rules-dvwa.yaml": {"fixture": "dvwa", "logs": ("db", "dvwa", "kunato")},
    "rules-juice-shop.yaml": {"fixture": "juice-shop", "logs": ("juice-shop", "kunato")},
    "rules-cve.yaml": {"fixture": "cve", "logs": ("cve", "kunato")},
    "rules-ffuf.yaml": {"fixture": "dvwa", "logs": ("db", "dvwa", "kunato")},
    "rules-ban.yaml": {"fixture": "origin", "logs": ("origin", "kunato")},
    "rules-backpressure.yaml": {"fixture": "origin", "logs": ("origin", "kunato")},
    "rules-availability.yaml": {"fixture": "origin", "logs": ("origin", "kunato")},
    "rules-connect.yaml": {"fixture": "none", "logs": ("kunato",)},
    "rules-pentest.yaml": {"fixture": "posture", "logs": ("posture", "kunato")},
}
MANUAL_PROTECTED_CONFIGS = {"rules-ffuf.yaml", "rules-ban.yaml",
                            "rules-backpressure.yaml", "rules-availability.yaml"}
MANUAL_TOOLS = {"python": "python", "sqlmap": "sqlmap",
                "nuclei": "nuclei", "ffuf": "python"}
PENTEST_FIXTURES = {
    "posture": "rules-pentest.yaml",
    "dvwa": "rules-dvwa.yaml",
    "juice-shop": "rules-juice-shop.yaml",
}
JUICE_SHOP_GOAL_TEMPLATE = "lab/templates/artex-juice-shop.md"
STRIX_MODES = ("blackbox", "greybox")
STRIX_SCAN_MODES = ("quick", "standard", "deep")
STRIX_TEMPLATES = {
    "blackbox": "templates/strix-blackbox.md",
    "greybox": "templates/strix-greybox.md",
}
STRIX_FIXTURE_BLACKBOX_TEMPLATES = {
    "posture": "templates/strix-blackbox.md",
    "dvwa": "templates/artex-intruder.md",
    "juice-shop": "templates/artex-juice-shop.md",
}
STRIX_CREDENTIAL_ENV_VARS = (
    "LLM_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_PROFILE",
)
STRIX_SCAN_MAX_FILES = 200
STRIX_SCAN_MAX_BYTES = 4 * 1024 * 1024
ARTEX_SCAN_MAX_FILES = 400
ARTEX_SCAN_MAX_BYTES = 4 * 1024 * 1024
ARTEX_SCAN_MAX_TOTAL = 64 * 1024 * 1024
ARTEX_ENV_DROP_PREFIXES = (
    "ARTEX_",
    "KUNATO_ARTEX_",
    "STRIX_",
    "LLM_",
    "OTEL_",
    "POSTGRES_",
)
ARTEX_ENV_DROP_NAMES = {
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "COMPOSE_FILE",
    "COMPOSE_PROJECT_NAME",
    "COMPOSE_PROFILES",
    "COMPOSE_ENV_FILES",
    "COMPOSE_PATH_SEPARATOR",
    "IMAGE",
}
ARTEX_GOAL_MAX_BYTES = 256 * 1024
ARTEX_DEFAULT_DESCRIPTION = "ARTEX lab assessment"
ARTEX_DEFAULT_TASK_TIMEOUT = 600
ARTEX_DEFAULT_MAX_TOKENS = 5_000_000
ARTEX_NATIVE_BUDGET_MIN_TOKENS = 70_000
ARTEX_DUMMY_IFACE = "kunato-artex0"
ARTEX_DEFAULT_TARGET_IP = "10.254.250.2"
ARTEX_DOCKER_MIN_MAJOR = 28
ARTEX_REQUIRED_IMAGES = ("artex", "artex_runner", "artex_worker", "artex_egress_proxy")
ARTEX_NEVER_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
ARTEX_TARGET_PLACEHOLDER = re.compile(r"\{\{\s*target\s*\}\}", re.IGNORECASE)
ARTEX_FIXTURE_PLACEHOLDER = re.compile(r"\{\{\s*fixture\s*\}\}", re.IGNORECASE)

FFUF_PROTECTION = """protection:
  enabled: true
  max_connections_per_ip: 32
  max_connections: 1024
  requests_per_second: 20
  burst: 60
  global_requests_per_second: 2000
  max_tracked_ips: 100000
  aggregate_ipv6_prefix: 64
  ban:
    violations: 5
    window: 10s
    duration: 60s
    max_duration: 1h
  behavior:
    enabled: true
    window: 60s
    min_requests: 10
    enumeration:
      enabled: true
      action: BLOCK
      not_found_ratio: 0.5
      distinct_paths: 8
    auth:
      enabled: false
    global_auth:
      enabled: false
"""

AVAILABILITY_TIMEOUTS = """timeouts:
  header_read: 15s
  body_read: 2s
  upstream_connect: 1s
  upstream_response: 1s
  shutdown_grace: 10s
  connection_idle: 60s
"""

CONNECT_TIMEOUTS = """timeouts:
  header_read: 5s
  body_read: 2s
  upstream_connect: 1s
  upstream_response: 5s
  shutdown_grace: 10s
  connection_idle: 60s
"""

AVAILABILITY_PROTECTION = """protection:
  enabled: true
  max_connections_per_ip: 8
  max_connections: 32
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  max_tracked_ips: 100
  aggregate_ipv6_prefix: 64
  ban:
    violations: 1000
    window: 60s
    duration: 1s
    max_duration: 1s
  behavior:
    enabled: false
"""

BAN_PROTECTION = """protection:
  enabled: true
  max_connections_per_ip: 64
  max_connections: 256
  requests_per_second: 1
  burst: 1
  global_requests_per_second: 10000
  max_tracked_ips: 100
  aggregate_ipv6_prefix: 64
  ban:
    violations: 2
    window: 10s
    duration: 2s
    max_duration: 2s
  behavior:
    enabled: false
"""

SCRAPING_PROTECTION = """protection:
  enabled: true
  allowlist: [127.0.0.1/32]
  max_connections_per_ip: 64
  max_connections: 256
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  max_tracked_ips: 100
  aggregate_ipv6_prefix: 64
  ban:
    violations: 1000
    window: 60s
    duration: 1s
    max_duration: 1s
  behavior:
    enabled: true
    window: 60s
    min_requests: 1
    enumeration:
      enabled: false
    auth:
      enabled: false
    global_auth:
      enabled: false
    scraping:
      enabled: true
      action: BLOCK
      min_requests: 8
      distinct_paths: 8
"""

GLOBAL_AUTH_PROTECTION = """protection:
  enabled: true
  allowlist: [127.0.0.1/32]
  max_connections_per_ip: 64
  max_connections: 256
  requests_per_second: 1000
  burst: 1000
  global_requests_per_second: 10000
  max_tracked_ips: 100
  aggregate_ipv6_prefix: 64
  ban:
    violations: 1000
    window: 60s
    duration: 1s
    max_duration: 1s
  behavior:
    enabled: true
    window: 60s
    min_requests: 1
    enumeration:
      enabled: false
    auth:
      enabled: false
    global_auth:
      enabled: true
      window: 60s
      min_failures: 6
      action: BLOCK
      ban: 10s
"""

BACKPRESSURE_PROTECTION = """protection:
  enabled: true
  max_connections_per_ip: 64
  max_connections: 256
  requests_per_second: 20
  burst: 20
  global_requests_per_second: 20
  max_tracked_ips: 100
  aggregate_ipv6_prefix: 64
  ban:
    violations: 1000
    window: 60s
    duration: 1s
    max_duration: 1s
  behavior:
    enabled: false
"""


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def parse_manual_publish(value):
    host, separator, port = value.rpartition(":")
    if not separator:
        host, port = "127.0.0.1", value
    if host in ("", "localhost"):
        host = "127.0.0.1"
    if host != "127.0.0.1":
        raise ValueError("--publish must bind the manual Kunato listener to 127.0.0.1")
    try:
        port = int(port)
    except ValueError as error:
        raise ValueError("--publish must be [127.0.0.1:]PORT") from error
    if not 1 <= port <= 65535:
        raise ValueError("--publish port must be between 1 and 65535")
    return host, port


def docker_bridge_gateways():
    result = command(["docker", "network", "ls", "--format", "{{.ID}}"], check=False)
    gateways = set()
    for network_id in result.stdout.split():
        inspected = command(["docker", "network", "inspect", network_id], check=False)
        if inspected.returncode:
            continue
        for network in json.loads(inspected.stdout):
            if network.get("Driver") != "bridge":
                continue
            for entry in network.get("IPAM", {}).get("Config") or []:
                if entry.get("Gateway"):
                    gateways.add(entry["Gateway"])
    return gateways


def default_attacker_bind(gateways):
    if "172.17.0.1" in gateways:
        return "172.17.0.1"
    for gateway in sorted(gateways):
        if not gateway.startswith("127."):
            return gateway
    return "127.0.0.1"


def validate_attacker_bind(host, gateways):
    if host == "127.0.0.1" or host in gateways:
        return host
    available = ", ".join(sorted(gateways)) or "none"
    raise ValueError(
        "Attacker bind must be 127.0.0.1 or a local Docker bridge gateway "
        f"(available: {available}); refusing to expose the lab elsewhere")


def shannon_workspace_name(run_id):
    """Format a run directory name as a lowercase Shannon workspace identifier."""
    slug = re.sub(r"[^a-z0-9-]+", "-", str(run_id).lower()).strip("-")
    return f"pentest-{slug}" if slug else "pentest-lab"


def strix_run_name(run_id):
    """Format a run directory name as a lowercase Strix run identifier."""
    slug = re.sub(r"[^a-z0-9-]+", "-", str(run_id).lower()).strip("-")
    return f"strix-{slug}" if slug else "strix-lab"


def validate_strix_bind(host, *, allow_loopback=False, gateways=None):
    """Ensure Strix does not target host loopback from inside its Docker sandbox."""
    if host == "127.0.0.1" and not allow_loopback:
        if gateways is not None and not gateways:
            raise ValueError(
                "No local Docker bridge gateway was found (is Docker running and "
                "accessible?). Strix runs tools inside a Docker sandbox container "
                "and cannot reach host loopback 127.0.0.1; start Docker or pass "
                "--allow-loopback only for a host-networked Strix setup")
        raise ValueError(
            "Strix runs tools inside a Docker sandbox container and cannot reach "
            "host loopback 127.0.0.1. Omit --bind to use a Docker bridge gateway "
            "(for example 172.17.0.1), or pass --allow-loopback only for a "
            "host-networked Strix setup")
    return host


def strix_preflight(strix_bin="strix", *, env=None, home=None):
    """Check whether the Strix CLI binary and LLM configuration are available."""
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    candidate = Path(strix_bin)
    if candidate.is_absolute() or os.sep in str(strix_bin):
        binary = (str(candidate.resolve())
                  if candidate.is_file() and os.access(candidate, os.X_OK) else None)
    else:
        binary = shutil.which(str(strix_bin))
    cli_config = home_dir / ".strix" / "cli-config.json"
    has_cli_config = cli_config.is_file()
    llm = (environ.get("STRIX_LLM") or "").strip() or None
    has_credentials = any((environ.get(name) or "").strip()
                          for name in STRIX_CREDENTIAL_ENV_VARS)
    issues = []
    if not binary:
        issues.append(
            f"Strix binary '{strix_bin}' was not found on PATH "
            "(install with: curl -sSL https://strix.ai/install | bash)")
    if not has_cli_config:
        if not llm:
            issues.append(
                "STRIX_LLM is not set and ~/.strix/cli-config.json was not found "
                "(example: export STRIX_LLM='anthropic/claude-sonnet-4-5')")
        if not has_credentials:
            issues.append(
                "No LLM credential environment variable is set "
                "(set LLM_API_KEY, LLM_API_BASE, or a provider API key, "
                "or configure ~/.strix/cli-config.json)")
    return {
        "binary": binary,
        "has_cli_config": has_cli_config,
        "llm": llm,
        "has_credentials": has_credentials,
        "ready": not issues,
        "issues": issues,
    }


def resolve_strix_instruction_file(mode, *, lab_dir, fixture="posture",
                                   custom_path=None, no_default=False):
    """Resolve the Strix instruction file for black-box or grey-box runs."""
    if mode not in STRIX_MODES:
        raise ValueError(f"Unsupported Strix mode: {mode}")
    if custom_path is not None:
        resolved = Path(custom_path).expanduser().resolve()
        if not resolved.is_file():
            raise ValueError(f"Strix instruction file does not exist: {custom_path}")
        return resolved
    if no_default:
        return None
    if mode == "blackbox" and fixture in STRIX_FIXTURE_BLACKBOX_TEMPLATES:
        rel_template = STRIX_FIXTURE_BLACKBOX_TEMPLATES[fixture]
    else:
        rel_template = STRIX_TEMPLATES[mode]
    template = (Path(lab_dir) / rel_template).resolve()
    if not template.is_file():
        raise ValueError(f"Built-in Strix instruction template is missing: {template}")
    return template


def render_strix_instruction(target, fixture, *, instruction_file=None,
                             goal_text=None, dest_path=None):
    """Expand optional {{target}}/{{fixture}} placeholders for Strix instructions."""
    if goal_text is not None:
        raw = str(goal_text).strip()
        if not raw:
            raise ValueError("--goal must not be empty")
        if len(raw.encode("utf-8")) > ARTEX_GOAL_MAX_BYTES:
            raise ValueError(f"--goal exceeds {ARTEX_GOAL_MAX_BYTES} bytes")
        rendered = ARTEX_TARGET_PLACEHOLDER.sub(lambda _m: str(target), raw)
        rendered = ARTEX_FIXTURE_PLACEHOLDER.sub(lambda _m: str(fixture), rendered)
        out_path = Path(dest_path) if dest_path is not None else None
        if out_path is not None:
            out_path.write_text(rendered + "\n", encoding="utf-8")
        return {
            "path": out_path,
            "source": "inline --goal",
            "rendered": True,
            "text": rendered,
        }
    if instruction_file is None:
        return {
            "path": None,
            "source": None,
            "rendered": False,
            "text": "",
        }
    src = Path(instruction_file)
    data = src.read_bytes()
    if len(data) > ARTEX_GOAL_MAX_BYTES:
        raise ValueError(f"Instruction file exceeds {ARTEX_GOAL_MAX_BYTES} bytes: {src}")
    raw = data.decode("utf-8")
    has_placeholder = bool(
        ARTEX_TARGET_PLACEHOLDER.search(raw) or ARTEX_FIXTURE_PLACEHOLDER.search(raw)
    )
    if not has_placeholder:
        return {
            "path": src,
            "source": str(src),
            "rendered": False,
            "text": raw,
        }
    rendered = ARTEX_TARGET_PLACEHOLDER.sub(lambda _m: str(target), raw)
    rendered = ARTEX_FIXTURE_PLACEHOLDER.sub(lambda _m: str(fixture), rendered)
    out_path = Path(dest_path) if dest_path is not None else src
    if dest_path is not None:
        out_path.write_text(rendered, encoding="utf-8")
    return {
        "path": out_path,
        "source": str(src),
        "rendered": True,
        "text": rendered,
    }


def strix_command(target, *, mode="blackbox", scan_mode="quick", source_dir=None,
                  instruction_file=None, instruction=None, non_interactive=True,
                  max_budget=None, max_turns=None, strix_bin="strix", extra_args=None):
    """Construct the argv list for invoking Strix against the Kunato pentest lab."""
    if mode not in STRIX_MODES:
        raise ValueError(f"Unsupported Strix mode: {mode}")
    if scan_mode not in STRIX_SCAN_MODES:
        raise ValueError(f"Unsupported Strix scan mode: {scan_mode}")
    if mode == "greybox" and not source_dir:
        raise ValueError("Grey-box Strix mode requires an isolated fixture source directory")
    argv = [str(strix_bin)]
    if non_interactive:
        argv.append("-n")
    argv += ["--target", str(target)]
    if mode == "greybox":
        argv += ["--target", str(source_dir)]
    argv += ["--scan-mode", scan_mode]
    if instruction_file is not None:
        argv += ["--instruction-file", str(instruction_file)]
    if instruction:
        argv += ["--instruction", str(instruction)]
    if max_budget is not None:
        try:
            budget = float(max_budget)
        except (TypeError, ValueError) as error:
            raise ValueError("--max-budget must be a positive number") from error
        if not math.isfinite(budget) or budget <= 0:
            raise ValueError("--max-budget must be a positive number")
        argv += ["--max-budget", f"{budget:g}"]
    if max_turns is not None:
        if isinstance(max_turns, bool) or not isinstance(max_turns, int) or max_turns < 1:
            raise ValueError("--max-turns must be a positive integer")
        argv += ["--max-turns", str(max_turns)]
    if extra_args:
        argv.extend(str(item) for item in extra_args)
    return argv


def prepare_strix_source_copy(source_dir, dest_dir):
    """Copy a fixture source directory into an isolated scratch path for Strix."""
    source = Path(source_dir)
    dest = Path(dest_dir)
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(
        source,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", ".shannon", ".playwright", "strix_runs"),
    )
    return dest


def collect_strix_artifacts(manual_dir):
    """Discover Strix logs, state DBs, traffic logs, and report files under manual/."""
    manual = Path(manual_dir)
    runs_root = manual / "strix_runs"
    runs = []
    if runs_root.is_dir():
        for entry in sorted(runs_root.iterdir()):
            if not entry.is_dir():
                continue
            reports = []
            for filename in ("penetration_test_report.md", "vulnerabilities.json",
                             "findings.sarif", "run.json", "strix.log"):
                candidate = entry / filename
                if candidate.is_file():
                    reports.append(str(candidate.relative_to(manual)))
            vuln_dir = entry / "vulnerabilities"
            vuln_files = (sorted(str(path.relative_to(manual))
                                 for path in vuln_dir.glob("*.md") if path.is_file())
                          if vuln_dir.is_dir() else [])
            agents_db = entry / ".state" / "agents.db"
            run_info = {
                "name": entry.name,
                "path": str(entry.relative_to(manual)),
                "reports": reports,
                "vulnerability_reports": len(vuln_files),
            }
            if agents_db.is_file():
                run_info["agents_db"] = str(agents_db.relative_to(manual))
            runs.append(run_info)
    log_file = manual / "strix.log"
    traffic_file = manual / "relay-traffic.jsonl"
    instruction_file = manual / "strix-instruction.md"
    result = {
        "log": "strix.log" if log_file.is_file() else None,
        "runs": runs,
    }
    if traffic_file.is_file():
        result["relay_traffic"] = "relay-traffic.jsonl"
    if instruction_file.is_file():
        result["instruction"] = "strix-instruction.md"
    return result


def detect_canary_in_strix_output(manual_dir, canary):
    """Return relative paths under manual/ where a seeded lab canary appeared."""
    if not canary:
        return []
    manual = Path(manual_dir)
    needle = str(canary).encode("utf-8", "replace")
    candidates = []
    log_file = manual / "strix.log"
    if log_file.is_file():
        candidates.append(log_file)
    runs_root = manual / "strix_runs"
    if runs_root.is_dir():
        for path in sorted(runs_root.rglob("*")):
            if len(candidates) >= STRIX_SCAN_MAX_FILES:
                break
            if path.is_file() and path.suffix.lower() in (
                ".md", ".json", ".sarif", ".log", ".txt", ".html", ".xml", ""
            ):
                candidates.append(path)
    matches = []
    for path in candidates:
        try:
            with path.open("rb") as handle:
                chunk = handle.read(STRIX_SCAN_MAX_BYTES)
        except OSError:
            continue
        if needle in chunk:
            matches.append(str(path.relative_to(manual)))
    return matches


def collect_artex_artifacts(manual_dir):
    """Discover ARTEX logs, API exports, task reports, and sandbox logs."""
    manual = Path(manual_dir)
    root = manual / "artex"
    if not root.is_dir():
        return {"directory": None, "logs": [], "task_reports": [], "sandbox_logs": [],
                "tasks": 0, "findings": 0}
    logs_root = root / "logs"
    logs = (sorted(str(path.relative_to(manual))
                   for path in logs_root.iterdir() if path.is_file())
            if logs_root.is_dir() else [])
    sandbox_root = root / "sandbox-logs"
    sandbox_logs = (sorted(str(path.relative_to(manual))
                          for path in sandbox_root.iterdir() if path.is_file())
                    if sandbox_root.is_dir() else [])
    api_root = root / "api"
    reports = (sorted(str(path.relative_to(manual))
                      for path in api_root.glob("task-*-report.md") if path.is_file())
               if api_root.is_dir() else [])
    tasks = 0
    task_list = api_root / "tasks.json"
    if task_list.is_file():
        try:
            data = json.loads(task_list.read_text())
        except (OSError, ValueError):
            data = []
        if isinstance(data, list):
            tasks = len(data)
    findings = 0
    if api_root.is_dir():
        for path in sorted(api_root.glob("task-*-findings.json")):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if isinstance(data, list):
                findings += len(data)
    traffic = 0
    traffic_file = api_root / "traffic.json"
    if traffic_file.is_file():
        try:
            data = json.loads(traffic_file.read_text())
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            raw = data.get("count", data.get("total", 0))
            if isinstance(raw, int) and raw > 0:
                traffic = raw
    return {
        "directory": "artex",
        "logs": logs,
        "task_reports": reports,
        "sandbox_logs": sandbox_logs,
        "tasks": tasks,
        "findings": findings,
        "traffic": traffic,
    }


def detect_canary_in_artex_output(manual_dir, canary):
    """Return relative paths under manual/ where a seeded lab canary appeared."""
    if not canary:
        return []
    manual = Path(manual_dir)
    root = manual / "artex"
    if not root.is_dir():
        return []
    needle = str(canary).encode("utf-8", "replace")
    candidates = []
    for path in sorted(root.rglob("*")):
        if len(candidates) >= ARTEX_SCAN_MAX_FILES:
            break
        if path.is_file() and not path.is_symlink():
            candidates.append(path)
    matches = []
    budget = ARTEX_SCAN_MAX_TOTAL
    for path in candidates:
        if budget <= 0:
            break
        try:
            with path.open("rb") as handle:
                chunk = handle.read(min(ARTEX_SCAN_MAX_BYTES, budget))
        except OSError:
            continue
        budget -= len(chunk)
        if needle in chunk:
            matches.append(str(path.relative_to(manual)))
    return matches


def terminate_process_tree(proc, *, new_session=False, grace=15):
    """Stop a subprocess (and its process group when started in a new session)."""
    if proc.poll() is not None:
        return
    for sig, wait_seconds in ((signal.SIGINT, grace), (signal.SIGTERM, 5), (signal.SIGKILL, 5)):
        try:
            if new_session:
                os.killpg(proc.pid, sig)
            else:
                proc.send_signal(sig)
        except ProcessLookupError:
            return
        try:
            proc.wait(timeout=wait_seconds)
            return
        except subprocess.TimeoutExpired:
            continue


def strix_process_env(env=None, *, reasoning_effort=None, max_child_agents=None):
    """Build the child environment for Strix, dropping generic IMAGE overrides."""
    child_env = dict(os.environ if env is None else env)
    child_env.pop("IMAGE", None)
    if reasoning_effort:
        child_env["STRIX_REASONING_EFFORT"] = normalize_reasoning_effort(reasoning_effort)
    if max_child_agents is not None:
        if isinstance(max_child_agents, bool) or not isinstance(max_child_agents, int) or max_child_agents < 1:
            raise ValueError("--max-child-agents must be a positive integer")
        child_env["STRIX_MAX_CHILD_AGENTS"] = str(max_child_agents)
    return child_env


def run_strix_process(argv, *, cwd, log_path, interactive=False, timeout=1800,
                      max_tokens=0, token_poll_interval=3.0, env=None):
    """Run Strix in cwd, streaming non-interactive output and enforcing timeout/token cap."""
    started = time.monotonic()
    wait_timeout = None if not timeout else timeout
    timed_out = False
    interrupted = False
    token_state = {
        "reached": False,
        "tokens": None,
    }
    stop_monitor = threading.Event()
    child_env = strix_process_env(env)

    def start_token_monitor(proc, *, new_session):
        if not max_tokens or max_tokens <= 0:
            return None

        def monitor():
            interval = max(0.05, float(token_poll_interval or 3.0))
            while not stop_monitor.wait(interval):
                if proc.poll() is not None:
                    return
                usage = read_strix_token_usage(cwd)
                if usage["counted"] >= max_tokens:
                    token_state["reached"] = True
                    token_state["tokens"] = usage
                    print(
                        f"\nStrix reached the token budget "
                        f"({usage['counted']:,}/{max_tokens:,} input+output tokens); "
                        "stopping process...",
                        flush=True,
                    )
                    terminate_process_tree(proc, new_session=new_session)
                    return

        thread = threading.Thread(target=monitor, name="strix-token-budget", daemon=True)
        thread.start()
        return thread

    if interactive:
        proc = subprocess.Popen(argv, cwd=str(cwd), env=child_env)
        monitor_thread = start_token_monitor(proc, new_session=False)
        try:
            proc.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            print(f"\nStrix timed out after {timeout}s; stopping process...", flush=True)
            terminate_process_tree(proc, new_session=False)
        except KeyboardInterrupt:
            interrupted = True
            print("\nStopping Strix and collecting pentest evidence...", flush=True)
            terminate_process_tree(proc, new_session=False)
        finally:
            stop_monitor.set()
            if monitor_thread is not None:
                monitor_thread.join(timeout=5)
        exit_code = proc.returncode
    else:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
            start_new_session=True,
        )
        monitor_thread = start_token_monitor(proc, new_session=True)
        with Path(log_path).open("w", encoding="utf-8") as log_file:
            def pump():
                assert proc.stdout is not None
                for line in proc.stdout:
                    log_file.write(line)
                    log_file.flush()
                    sys.stdout.write(line)
                    sys.stdout.flush()

            reader = threading.Thread(target=pump, daemon=True)
            reader.start()
            try:
                proc.wait(timeout=wait_timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                print(f"\nStrix timed out after {timeout}s; stopping process group...", flush=True)
                terminate_process_tree(proc, new_session=True)
            except KeyboardInterrupt:
                interrupted = True
                print("\nStopping Strix and collecting pentest evidence...", flush=True)
                terminate_process_tree(proc, new_session=True)
            finally:
                stop_monitor.set()
                if monitor_thread is not None:
                    monitor_thread.join(timeout=5)
                reader.join(timeout=10)
                if proc.stdout is not None:
                    proc.stdout.close()
        exit_code = proc.returncode
    final_tokens = read_strix_token_usage(cwd)
    if token_state["tokens"] and token_state["tokens"]["counted"] > final_tokens["counted"]:
        final_tokens = token_state["tokens"]
    return {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "interrupted": interrupted,
        "token_budget_reached": token_state["reached"],
        "tokens": final_tokens if final_tokens["counted"] > 0 else None,
        "duration_seconds": round(time.monotonic() - started, 2),
    }


def artex_project_name(run_id):
    slug = re.sub(r"[^a-z0-9-]+", "-", str(run_id).lower()).strip("-")
    return f"kunato-artex-{slug}" if slug else "kunato-artex-lab"


def ensure_host_port(host, port, label):
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind((host, port))
    except OSError as error:
        detail = error.strerror or str(error)
        raise ValueError(f"{label} {host}:{port} is not available: {detail}") from error
    finally:
        probe.close()


def free_host_port(host, *, exclude=()):
    while True:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, 0))
            port = int(probe.getsockname()[1])
        finally:
            probe.close()
        if port not in exclude:
            return port


def write_private_file(path, content):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as target:
        target.write(content)
    os.chmod(path, 0o600)


def artex_dummy_setup_hint(ip=ARTEX_DEFAULT_TARGET_IP, iface=ARTEX_DUMMY_IFACE):
    return (
        f"sudo ip link add {iface} type dummy && "
        f"sudo ip addr add {ip}/32 dev {iface} && "
        f"sudo ip link set {iface} up"
    )


def docker_bridge_gateways():
    """Return IPv4 gateway addresses of all Docker bridge networks."""
    listed = command(
        ["docker", "network", "ls", "--filter", "driver=bridge", "--format", "{{.Name}}"],
        check=False, quiet=True,
    )
    if listed.returncode:
        return set()
    names = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    if not names:
        return set()
    inspected = command(["docker", "network", "inspect", *names], check=False, quiet=True)
    if inspected.returncode:
        return set()
    try:
        items = json.loads(inspected.stdout or "[]")
    except ValueError:
        return set()
    gateways = set()
    for item in items:
        if not isinstance(item, dict) or item.get("Driver") != "bridge":
            continue
        configs = (item.get("IPAM") or {}).get("Config") or []
        for config in configs:
            gateway = str(config.get("Gateway") or "").strip()
            if not gateway:
                continue
            try:
                addr = ipaddress.ip_address(gateway)
            except ValueError:
                continue
            if addr.version == 4:
                gateways.add(str(addr))
    return gateways


def host_dummy_ipv4_addresses():
    """Return active Linux dummy interface (ifname, ipv4) pairs outside ARTEX never-CIDRs."""
    links_res = command(["ip", "-d", "-j", "link", "show"], check=False, quiet=True)
    if links_res.returncode:
        return []
    addrs_res = command(["ip", "-j", "-4", "addr", "show"], check=False, quiet=True)
    if addrs_res.returncode:
        return []
    try:
        links = json.loads(links_res.stdout or "[]")
        addrs = json.loads(addrs_res.stdout or "[]")
    except ValueError:
        return []
    dummy_ifaces = set()
    for link in links:
        if not isinstance(link, dict):
            continue
        kind = ((link.get("linkinfo") or {}).get("info_kind") or "").lower()
        flags = set(link.get("flags") or [])
        if kind == "dummy" and "UP" in flags:
            name = str(link.get("ifname") or "").strip()
            if name:
                dummy_ifaces.add(name)
    results = []
    for entry in addrs:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("ifname") or "").strip()
        if name not in dummy_ifaces:
            continue
        for info in entry.get("addr_info") or []:
            if info.get("family") != "inet":
                continue
            local = str(info.get("local") or "").strip()
            try:
                addr = ipaddress.IPv4Address(local)
            except ValueError:
                continue
            if any(addr in net for net in ARTEX_NEVER_NETWORKS):
                continue
            results.append((name, str(addr)))
    return results


def validate_artex_target_ip_syntax(raw_ip):
    """Validate that raw_ip is an IPv4 literal outside BaaRai/ARTEX never-CIDRs."""
    text = str(raw_ip or "").strip()
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError as error:
        raise ValueError(f"--target-bind must be an IPv4 address, got {raw_ip!r}") from error
    if any(addr in net for net in ARTEX_NEVER_NETWORKS):
        raise ValueError(
            f"--target-bind {addr} falls inside BaaRai/ARTEX's hard-denied "
            "ARTEX_NEVER_CIDRS (loopback, link-local, CGNAT/management, or metadata)")
    return str(addr)


def resolve_artex_target_bind(explicit=None, *, dry_run=False):
    """Resolve and validate a non-LAN host dummy IPv4 for BaaRai/ARTEX."""
    candidates = host_dummy_ipv4_addresses()
    by_ip = {ip: iface for iface, ip in candidates}
    if explicit is not None:
        chosen = validate_artex_target_ip_syntax(explicit)
        if dry_run:
            return {"ip": chosen, "iface": by_ip.get(chosen), "ready": chosen in by_ip}
        gateways = docker_bridge_gateways()
        if chosen in gateways:
            raise ValueError(
                f"--target-bind {chosen} is a Docker bridge gateway, which "
                "BaaRai/ARTEX's artex-runner unconditionally blocks in ARTEX_NEVER_CIDRS. "
                f"Create a host dummy interface instead: {artex_dummy_setup_hint()}")
        if chosen not in by_ip:
            raise ValueError(
                f"--target-bind {chosen} is not assigned to an active Linux dummy "
                "interface (physical LAN interfaces are refused to avoid exposing lab "
                f"fixtures). Create one with: {artex_dummy_setup_hint(ip=chosen)}")
        return {"ip": chosen, "iface": by_ip[chosen], "ready": True}
    gateways = set() if dry_run else docker_bridge_gateways()
    usable = [(iface, ip) for iface, ip in candidates if ip not in gateways]
    if not usable:
        if dry_run:
            return {"ip": None, "iface": None, "ready": False}
        raise ValueError(
            "BaaRai/ARTEX blocks all Docker bridge gateways in ARTEX_NEVER_CIDRS, so "
            "the ARTEX lane requires a non-LAN host dummy interface IPv4. "
            f"Create one once with: {artex_dummy_setup_hint()}")
    for iface, ip in usable:
        if ip == ARTEX_DEFAULT_TARGET_IP or iface == ARTEX_DUMMY_IFACE:
            return {"ip": ip, "iface": iface, "ready": True}
    if len(usable) == 1:
        iface, ip = usable[0]
        return {"ip": ip, "iface": iface, "ready": True}
    choices = ", ".join(f"{ip} ({iface})" for iface, ip in usable)
    raise ValueError(
        f"Multiple active host dummy interfaces found ({choices}); "
        "pass --target-bind IP explicitly")


def ensure_artex_docker_engine():
    """Verify Docker Engine meets BaaRai/ARTEX's isolated task-bridge requirement."""
    result = command(["docker", "version", "--format", "{{.Server.Version}}"],
                     check=False, quiet=True)
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-400:]
        raise ValueError(f"Cannot query Docker Engine version: {detail}")
    raw = result.stdout.strip()
    match = re.match(r"^(\d+)", raw)
    if not match or int(match.group(1)) < ARTEX_DOCKER_MIN_MAJOR:
        raise ValueError(
            f"BaaRai/ARTEX requires Docker Engine {ARTEX_DOCKER_MIN_MAJOR}+ "
            f"for isolated task bridges (found {raw!r})")
    return raw


def read_artex_setup_token(compose_args, env, *, timeout=30, interval=0.5):
    """Read the one-time /setup token printed to stderr by BaaRai/ARTEX."""
    deadline = time.monotonic() + timeout
    while True:
        result = command(
            [*compose_args, "logs", "--no-color", "--no-log-prefix", "artex"],
            env=env, check=False, quiet=True, timeout=30,
        )
        token = parse_setup_token(result.stdout + "\n" + result.stderr)
        if token:
            return token
        if time.monotonic() >= deadline:
            raise ArtexError(
                "Timed out waiting for BaaRai/ARTEX to print its one-time setup token")
        time.sleep(interval)


def artex_compose_environment(*, base_env, manifest, data_dir,
                              control_network, runner_network,
                              egress_network, capture_network,
                              task_net_prefix, api_port, proxy_port,
                              run_secrets, llm_private_endpoints="",
                              task_budget_tokens=0):
    environment = {
        key: value for key, value in base_env.items()
        if key not in ARTEX_ENV_DROP_NAMES
        and not key.startswith(ARTEX_ENV_DROP_PREFIXES)
    }
    data_root = Path(data_dir).resolve()
    artex_images = manifest["artex_images"]
    budget_value = (
        str(int(task_budget_tokens))
        if int(task_budget_tokens or 0) >= ARTEX_NATIVE_BUDGET_MIN_TOKENS
        else ""
    )
    environment.update({
        "POSTGRES_USER": "artex",
        "POSTGRES_DB": "artex",
        "POSTGRES_PASSWORD": run_secrets["postgres_password"],
        "ARTEX_RUNNER_TOKEN": run_secrets["runner_token"],
        "ARTEX_SANDBOX": "required",
        "ARTEX_LANDLOCK": "enforce",
        "ARTEX_STATEFUL_GUARD": "on",
        "ARTEX_UNTRUSTED_BOUNDARY": "1",
        "ARTEX_UPDATE_CHECK": "",
        "ARTEX_RUNNER_URL": "http://artex-runner:8789",
        "ARTEX_WORKER_IMAGE": artex_images["artex_worker"]["id"],
        "ARTEX_EGRESS_PROXY_IMAGE": artex_images["artex_egress_proxy"]["id"],
        "ARTEX_HOST_WORKSPACE_ROOT": str(data_root / "tasks"),
        "ARTEX_HOST_AUDIT_ROOT": str(data_root / "egress-audit"),
        "ARTEX_TASK_NET_PREFIX": task_net_prefix,
        "ARTEX_EGRESS_NET": egress_network,
        "ARTEX_CAPTURE_NET": capture_network,
        "ARTEX_CAPTURE_UPSTREAM": "artex:8788",
        "ARTEX_WORKER_EXTRA_BINDS": "",
        "ARTEX_WORKER_EXTRA_BIND_ROOTS": "",
        "ARTEX_WORKER_KVM": "",
        "ARTEX_LLM_PRIVATE_ENDPOINTS": str(llm_private_endpoints or ""),
        "ARTEX_TASK_BUDGET_TOKENS": budget_value,
        "KUNATO_ARTEX_IMAGE": artex_images["artex"]["id"],
        "KUNATO_ARTEX_RUNNER_IMAGE": artex_images["artex_runner"]["id"],
        "KUNATO_ARTEX_POSTGRES_IMAGE": manifest["images"]["postgres"]["id"],
        "KUNATO_ARTEX_CONTROL_NETWORK": control_network,
        "KUNATO_ARTEX_RUNNER_NETWORK": runner_network,
        "KUNATO_ARTEX_API_PORT": str(api_port),
        "KUNATO_ARTEX_PROXY_PORT": str(proxy_port),
    })
    return environment


def artex_service_environment(service):
    environment = service.get("environment") or {}
    if isinstance(environment, dict):
        return {str(key): "" if value is None else str(value)
                for key, value in environment.items()}
    if isinstance(environment, list):
        result = {}
        for item in environment:
            if isinstance(item, str):
                key, separator, value = item.partition("=")
                result[key] = value if separator else ""
        return result
    return {}


def validate_artex_compose(rendered, *, image_id, runner_image_id,
                           worker_image_id, egress_proxy_image_id,
                           postgres_image_id, control_network, runner_network,
                           egress_network, capture_network, task_net_prefix,
                           api_port, proxy_port):
    services = rendered.get("services")
    expected_services = {"artex", "artex-runner", "postgres"}
    if not isinstance(services, dict) or set(services) != expected_services:
        raise ValueError("ARTEX Compose must start exactly the reviewed service set")
    expected_images = {
        "artex": image_id,
        "artex-runner": runner_image_id,
        "postgres": postgres_image_id,
    }
    expected_service_networks = {
        "artex": {"default", "runner-net", "capture-net"},
        "artex-runner": {"runner-net"},
        "postgres": {"default"},
    }
    for name, expected_image in expected_images.items():
        service = services[name]
        if service.get("image") != expected_image:
            raise ValueError(f"ARTEX Compose service {name} uses an unpinned image")
        if service.get("build"):
            raise ValueError(f"ARTEX Compose service {name} must not build at runtime")
        if service.get("privileged"):
            raise ValueError(f"ARTEX Compose service {name} requests privileged mode")
        if service.get("restart") not in (None, "no"):
            raise ValueError(f"ARTEX Compose service {name} must not restart automatically")
        network_mode = service.get("network_mode")
        if network_mode not in (None, "none"):
            raise ValueError(f"ARTEX Compose service {name} uses host or shared networking")
        if name != "artex" and service.get("ports"):
            raise ValueError(f"ARTEX Compose service {name} must not publish ports")
        service_networks = set((service.get("networks") or {}).keys())
        if service_networks != expected_service_networks[name]:
            raise ValueError(f"ARTEX Compose service {name} has an unexpected network")
    artex = services["artex"]
    expected_ports = {8787: api_port, 8788: proxy_port}
    actual_ports = {}
    for port in artex.get("ports") or []:
        if (port.get("mode", "ingress") != "ingress"
                or port.get("protocol", "tcp") != "tcp"
                or port.get("host_ip") != "127.0.0.1"):
            raise ValueError("ARTEX control ports must bind IPv4 loopback only")
        target = port.get("target")
        if target not in expected_ports:
            raise ValueError("ARTEX control plane publishes an unexpected port")
        published = int(str(port.get("published", "0")))
        if published != expected_ports[target]:
            raise ValueError("ARTEX control plane published port does not match the run")
        actual_ports[target] = published
    if actual_ports != expected_ports:
        raise ValueError("ARTEX control plane must publish only the API and proxy ports")
    networks = rendered.get("networks") or {}
    required_networks = {
        "default": (control_network, False),
        "runner-net": (runner_network, True),
        "capture-net": (capture_network, True),
    }
    optional_networks = {
        "egress-net": (egress_network, False),
    }
    network_keys = set(networks)
    if (not set(required_networks).issubset(network_keys)
            or not network_keys.issubset(set(required_networks) | set(optional_networks))):
        raise ValueError("ARTEX Compose must declare only the reviewed networks")
    for net_key, (expected_name, require_internal) in {
        **required_networks,
        **optional_networks,
    }.items():
        if net_key not in networks:
            continue
        config = networks[net_key] or {}
        if config.get("name") != expected_name:
            raise ValueError(f"ARTEX network {net_key} name does not match the run")
        if require_internal and not config.get("internal"):
            raise ValueError(f"ARTEX network {net_key} must be internal")
        if not require_internal and config.get("internal"):
            raise ValueError(f"ARTEX network {net_key} must not be internal")
    artex_env = artex_service_environment(artex)
    expected_artex_env = {
        "ARTEX_SANDBOX": "required",
        "ARTEX_RUNNER_URL": "http://artex-runner:8789",
        "ARTEX_STATEFUL_GUARD": "on",
    }
    for key, expected in expected_artex_env.items():
        if artex_env.get(key) != expected:
            raise ValueError(f"ARTEX Compose control setting {key} is unexpected")
    for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY",
                "GEMINI_API_KEY", "GOOGLE_API_KEY", "ARTEX_LLM_API_KEY",
                "ARTEX_LLM_PROVIDER", "ARTEX_LLM_MODEL",
                "ARTEX_LLM_BASE_URL", "ARTEX_LLM_PROXY",
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"):
        if artex_env.get(key):
            raise ValueError(f"ARTEX Compose must not receive host external setting {key}")
    runner_env = artex_service_environment(services["artex-runner"])
    expected_runner_env = {
        "ARTEX_WORKER_IMAGE": worker_image_id,
        "ARTEX_EGRESS_PROXY_IMAGE": egress_proxy_image_id,
        "ARTEX_TASK_NET_PREFIX": task_net_prefix,
        "ARTEX_EGRESS_NET": egress_network,
        "ARTEX_CAPTURE_NET": capture_network,
        "ARTEX_CAPTURE_UPSTREAM": "artex:8788",
        "ARTEX_LANDLOCK": "enforce",
    }
    for key, expected in expected_runner_env.items():
        if runner_env.get(key) != expected:
            raise ValueError(f"ARTEX Compose runner setting {key} is unexpected")
    for key in ("ARTEX_WORKER_EXTRA_BINDS", "ARTEX_WORKER_EXTRA_BIND_ROOTS",
                "ARTEX_WORKER_KVM"):
        if runner_env.get(key):
            raise ValueError(f"ARTEX Compose runner must not enable {key}")


def artex_task_network_names(task_net_prefix):
    result = command(["docker", "network", "ls", "--format", "{{.Name}}"],
                     check=False, quiet=True)
    if result.returncode:
        return []
    return sorted(
        line.strip() for line in result.stdout.splitlines()
        if line.strip().startswith(task_net_prefix)
    )


def artex_sandbox_container_ids(networks):
    if isinstance(networks, str):
        networks = [networks]
    ids = []
    seen = set()
    for network in networks:
        if not network:
            continue
        result = command(
            ["docker", "ps", "-aq",
             "--filter", f"network={network}",
             "--filter", "label=artex.managed_by=artex-runner"],
            check=False, quiet=True,
        )
        for container_id in result.stdout.split():
            if container_id not in seen:
                seen.add(container_id)
                ids.append(container_id)
    return ids


def collect_artex_sandbox_logs(networks, destination):
    destination = Path(destination)
    ids = artex_sandbox_container_ids(networks)
    if not ids:
        return []
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination.chmod(0o700)
    inspected = json.loads(
        command(["docker", "inspect", *ids], check=False, quiet=True).stdout or "[]")
    by_id = {item.get("Id"): item for item in inspected if isinstance(item, dict)}
    entries = []
    for container_id in ids:
        info = by_id.get(container_id, {})
        name = str(info.get("Name") or container_id).lstrip("/")
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or container_id[:12]
        log_name = f"{safe}-{container_id[:12]}.log"
        result = command(["docker", "logs", "--tail", "5000", container_id],
                         check=False, quiet=True)
        write_private_file(destination / log_name, result.stdout + result.stderr)
        entries.append({
            "name": name,
            "id": container_id,
            "state": (info.get("State") or {}).get("Status"),
            "image": (info.get("Config") or {}).get("Image"),
        })
    containers_path = destination / "containers.json"
    write_json(containers_path, entries)
    os.chmod(containers_path, 0o600)
    return entries


def remove_artex_sandbox_containers(networks):
    ids = artex_sandbox_container_ids(networks)
    if ids:
        command(["docker", "rm", "-f", *ids], check=False, quiet=True)
    return ids


def remove_artex_network(name, *, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        result = command(["docker", "network", "rm", name], check=False, quiet=True)
        if result.returncode == 0:
            return
        present = command(["docker", "network", "inspect", name], check=False, quiet=True)
        if present.returncode != 0:
            return
        if time.monotonic() >= deadline:
            detail = (result.stderr or result.stdout).strip()[-400:]
            raise ValueError(f"ARTEX network {name} remains after cleanup: {detail}")
        time.sleep(0.25)


def load_artex_goal_inputs(args):
    inline = getattr(args, "goal", None)
    goal_file = getattr(args, "goal_file", None)
    if inline is not None and goal_file is not None:
        raise ValueError("Use either --goal or --goal-file, not both")
    if inline is not None:
        goal_template = str(inline)
        source = "inline"
    elif goal_file is not None:
        path = Path(str(goal_file)).expanduser()
        try:
            if path.stat().st_size > ARTEX_GOAL_MAX_BYTES:
                raise ValueError(
                    f"ARTEX goal file exceeds {ARTEX_GOAL_MAX_BYTES // 1024} KiB: {path}")
            goal_template = path.read_text(encoding="utf-8")
        except OSError as error:
            raise ValueError(f"cannot read ARTEX goal file {path}: {error}") from error
        source = str(path)
    else:
        return None
    if not goal_template.strip():
        raise ValueError("ARTEX goal must not be empty")
    if not ARTEX_TARGET_PLACEHOLDER.search(goal_template):
        raise ValueError(
            "ARTEX headless goals must contain {{target}}; "
            "the lane injects the runtime target URL")
    description_template = getattr(args, "description", None)
    if description_template is None or not str(description_template).strip():
        description_template = ARTEX_DEFAULT_DESCRIPTION
    return {
        "goal_template": goal_template,
        "description_template": str(description_template),
        "source": source,
    }


def render_artex_goal_inputs(inputs, target, fixture):
    def replace_target(_match):
        return target

    def replace_fixture(_match):
        return fixture

    goal = ARTEX_TARGET_PLACEHOLDER.sub(replace_target, inputs["goal_template"])
    goal = ARTEX_FIXTURE_PLACEHOLDER.sub(replace_fixture, goal).strip()
    description = ARTEX_TARGET_PLACEHOLDER.sub(
        replace_target, inputs["description_template"])
    description = ARTEX_FIXTURE_PLACEHOLDER.sub(
        replace_fixture, description).strip()
    if not goal:
        raise ValueError("ARTEX rendered task goal is empty")
    if target not in goal:
        raise ValueError("ARTEX rendered task goal does not contain the target URL")
    if "[targetless]" not in goal and len(goal) < ARTEX_MIN_GOAL_LEN:
        raise ValueError(
            f"ARTEX rendered task goal must be at least {ARTEX_MIN_GOAL_LEN} "
            "characters (BaaRai/ARTEX goal gate)")
    if not description:
        raise ValueError("ARTEX rendered task description is empty")
    return {
        "goal": goal,
        "description": description,
        "source": inputs["source"],
    }


def active_lab_network_names():
    result = command(
        ["docker", "network", "ls", "--format", "{{.Name}}"],
        check=False, quiet=True)
    if result.returncode:
        return []
    names = set()
    for line in result.stdout.splitlines():
        name = line.strip()
        if re.fullmatch(r"kunato-lab-[a-z0-9-]+_blackhole", name):
            names.add(name)
    return sorted(names)


def ensure_lab_slot():
    networks = active_lab_network_names()
    if not networks:
        return
    hints = []
    if WORK.is_dir():
        directories = {
            entry.name.lower(): entry
            for entry in WORK.iterdir() if entry.is_dir()
        }
        for network in networks:
            slug = network[len("kunato-lab-"):-len("_blackhole")]
            candidate = directories.get(slug)
            if candidate is not None:
                hints.append(str(candidate.relative_to(ROOT)))
    message = (
        "Another Kunato lab run appears active "
        f"(network {', '.join(networks)}). Stop that lane with Ctrl-C once; "
        "if its controller has already ended, clean it with "
        "'scripts/security-lab.sh down <run-directory>'."
    )
    if hints:
        message += " Candidate run directory: " + ", ".join(sorted(set(hints))) + "."
    raise ValueError(message)


ensure_artex_lab_slot = ensure_lab_slot


def cleanup_artex_run(directory):
    directory = Path(directory)
    try:
        manifest = json.loads((directory / "manifest.json").read_text())
    except (OSError, ValueError):
        return False
    if manifest.get("suite") != "artex":
        return False
    project_name = artex_project_name(directory.name)
    control_network = f"{project_name}-control"
    runner_network = f"{project_name}-runner"
    egress_network = f"{project_name}-egress"
    capture_network = f"{project_name}-capture"
    task_net_prefix = f"{project_name}-task-"
    task_networks = artex_task_network_names(task_net_prefix)
    sandbox_networks = [egress_network, capture_network, *task_networks]
    all_networks = [control_network, runner_network, egress_network,
                    capture_network, *task_networks]
    errors = []
    try:
        remove_artex_sandbox_containers(sandbox_networks)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(f"sandbox containers: {error}")
    try:
        container_ids = command(
            ["docker", "ps", "-aq", "--filter",
             f"label=com.docker.compose.project={project_name}"],
            check=False, quiet=True).stdout.split()
        if container_ids:
            result = command(["docker", "rm", "-f", *container_ids],
                             check=False, quiet=True)
            if result.returncode:
                detail = (result.stderr or result.stdout).strip()[-400:]
                errors.append(f"compose containers: {detail}")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(f"compose containers: {error}")
    try:
        volumes = command(
            ["docker", "volume", "ls", "-q", "--filter",
             f"label=com.docker.compose.project={project_name}"],
            check=False, quiet=True).stdout.split()
        if volumes:
            result = command(["docker", "volume", "rm", *volumes],
                             check=False, quiet=True)
            if result.returncode:
                detail = (result.stderr or result.stdout).strip()[-400:]
                errors.append(f"volumes: {detail}")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(f"volumes: {error}")
    for network in all_networks:
        try:
            remove_artex_network(network)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            errors.append(f"network {network}: {error}")
    leftovers = []
    try:
        remaining_containers = command(
            ["docker", "ps", "-aq", "--filter",
             f"label=com.docker.compose.project={project_name}"],
            check=False, quiet=True).stdout.split()
        remaining_volumes = command(
            ["docker", "volume", "ls", "-q", "--filter",
             f"label=com.docker.compose.project={project_name}"],
            check=False, quiet=True).stdout.split()
        remaining_task_networks = artex_task_network_names(task_net_prefix)
        remaining_sandbox = artex_sandbox_container_ids(
            [egress_network, capture_network, *remaining_task_networks])
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        errors.append(f"cleanup verification: {error}")
        remaining_containers = remaining_volumes = remaining_sandbox = []
        remaining_task_networks = []
    if remaining_containers:
        leftovers.append("containers: " + ", ".join(remaining_containers))
    if remaining_sandbox:
        leftovers.append("sandbox containers: " + ", ".join(remaining_sandbox))
    if remaining_volumes:
        leftovers.append("volumes: " + ", ".join(remaining_volumes))
    for network in (control_network, runner_network, egress_network,
                    capture_network, *remaining_task_networks):
        try:
            if command(["docker", "network", "inspect", network],
                       check=False, quiet=True).returncode == 0:
                leftovers.append(f"network: {network}")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            errors.append(f"network check {network}: {error}")
    credentials = directory / "manual/artex/credentials.txt"
    if credentials.is_file():
        try:
            credentials.unlink()
        except OSError as error:
            errors.append(f"credentials: {error}")
    details = errors + leftovers
    if details:
        raise ValueError("ARTEX cleanup incomplete (" + "; ".join(details) + ")")
    return True


def manual_listen_port(config_path):
    match = re.search(r"(?m)^listen:\s*0\.0\.0\.0:(\d+)\s*$", Path(config_path).read_text())
    if not match:
        raise ValueError(f"Cannot find the Kunato listener in {config_path}")
    port = int(match.group(1))
    if not 1 <= port <= 65535:
        raise ValueError(f"Kunato listener port is out of range in {config_path}")
    return port


class ManualForwarder(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, server_address, handler, *, limit=32):
        self.limit = threading.BoundedSemaphore(limit)
        super().__init__(server_address, handler)

    def process_request(self, request, client_address):
        if not self.limit.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.limit.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.limit.release()


class ManualForwarderHandler(socketserver.BaseRequestHandler):
    def handle(self):
        upstream = socket.create_connection(self.server.target, timeout=5)
        try:
            self.request.settimeout(None)
            upstream.settimeout(None)
            threads = [threading.Thread(target=self._pipe,
                                        args=(self.request, upstream)),
                       threading.Thread(target=self._pipe,
                                        args=(upstream, self.request))]
            for thread in threads:
                thread.daemon = True
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            upstream.close()

    @staticmethod
    def _pipe(source, sink):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                sink.sendall(data)
        except OSError:
            pass
        finally:
            try:
                sink.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def tree_hash(directory):
    digest = hashlib.sha256()
    for path in sorted(path for path in directory.rglob("*") if path.is_file()):
        digest.update(str(path.relative_to(directory)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def source_hash():
    digest = hashlib.sha256()
    for path in sorted([ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "examples/h3probe.rs",
                            *ROOT.glob("src/**/*.rs")]):
        digest.update(str(path.relative_to(ROOT)).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def download(url, destination):
    request = urllib.request.Request(url, headers={"User-Agent": "kunato-lab/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response:
        with destination.open("wb") as sink:
            shutil.copyfileobj(response, sink)


def validate_artex_lock(lock):
    artex = lock.get("artex")
    if not isinstance(artex, dict):
        raise ValueError("ARTEX lock entry is missing")
    if artex.get("repository") != "BaaRai/ARTEX":
        raise ValueError("ARTEX lock repository must be BaaRai/ARTEX")
    if artex.get("ref") != "main":
        raise ValueError("ARTEX lock ref must be main")
    commit = str(artex.get("commit", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("ARTEX lock commit must be a 40-character SHA-1 digest")
    expected_version = f"main-{commit[:12]}"
    if artex.get("version") != expected_version:
        raise ValueError(f"ARTEX lock version must be {expected_version}")
    expected_url = f"https://github.com/BaaRai/ARTEX/archive/{commit}.tar.gz"
    if artex.get("source_url") != expected_url:
        raise ValueError("ARTEX source URL must name the pinned BaaRai/ARTEX commit archive")
    for field in ("source_sha256", "compose_sha256", "skills_sha256", "license_sha256"):
        if not re.fullmatch(r"[0-9a-f]{64}", str(artex.get(field, ""))):
            raise ValueError(f"ARTEX lock {field} must be a SHA-256 digest")
    images = artex.get("images")
    if not isinstance(images, dict) or set(images) != set(ARTEX_REQUIRED_IMAGES):
        raise ValueError("ARTEX lock images must define artex, artex_runner, artex_worker, and artex_egress_proxy")
    for name in ARTEX_REQUIRED_IMAGES:
        spec = images[name]
        if not isinstance(spec, dict):
            raise ValueError(f"ARTEX image lock entry is invalid: {name}")
        dockerfile = str(spec.get("dockerfile", ""))
        image_tag = str(spec.get("image_tag", ""))
        if not re.fullmatch(r"Dockerfile(\.[A-Za-z0-9_.-]+)?", dockerfile):
            raise ValueError(f"ARTEX image lock dockerfile is invalid: {name}")
        if not re.fullmatch(r"kunato-lab/artex[a-z0-9-]*:[a-z0-9._-]+", image_tag):
            raise ValueError(f"ARTEX image lock tag is invalid: {name}")
    if "postgres" not in lock.get("images", {}):
        raise ValueError("ARTEX image lock entry is missing: postgres")
    return artex


def extract_artex_source(archive, commit, destination, *, full=False):
    root = f"ARTEX-{commit}"
    allowed = {f"{root}/docker-compose.yml", f"{root}/LICENSE"}
    skills_prefix = f"{root}/skills/"
    destination = Path(destination)
    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.parent / f".{destination.name}-extract-{uuid.uuid4().hex}"
    temporary.mkdir()
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            for member in bundle.getmembers():
                if not full and member.name not in allowed and not member.name.startswith(skills_prefix):
                    continue
                parts = Path(member.name).parts
                if not parts or parts[0] != root or ".." in parts:
                    raise ValueError("ARTEX source archive contains an unsafe path")
                if member.issym() or member.islnk():
                    raise ValueError("ARTEX source archive contains links")
                if not (member.isfile() or member.isdir()):
                    continue
                target = temporary / member.name
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    os.chmod(target, member.mode & 0o777)
                    continue
                source = bundle.extractfile(member)
                if source is None:
                    raise ValueError("ARTEX source archive has an unreadable file")
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("wb") as sink:
                    shutil.copyfileobj(source, sink)
                source.close()
                os.chmod(target, member.mode & 0o777)
        source = temporary / root
        if (not (source / "docker-compose.yml").is_file()
                or not (source / "LICENSE").is_file()
                or not (source / "skills").is_dir()):
            raise ValueError("ARTEX source archive is incomplete")
        shutil.move(str(source), str(destination))
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


def prepared_artex(lock):
    artex = validate_artex_lock(lock)
    directory = PREPARED / "artex" / artex["version"]
    compose = directory / "docker-compose.yml"
    license_file = directory / "LICENSE"
    skills = directory / "skills"
    if (not compose.is_file() or not license_file.is_file() or not skills.is_dir()
            or sha256(compose) != artex["compose_sha256"]
            or sha256(license_file) != artex["license_sha256"]
            or tree_hash(skills) != artex["skills_sha256"]):
        raise ValueError("Prepared ARTEX sources are missing or stale; run prepare")
    return directory


def ensure_artex_archive(artex_lock):
    archive = WORK / f"artex-{artex_lock['version']}.tar.gz"
    if not archive.exists() or sha256(archive) != artex_lock["source_sha256"]:
        download(artex_lock["source_url"], archive)
    if sha256(archive) != artex_lock["source_sha256"]:
        raise ValueError("Downloaded ARTEX source archive does not match the lock")
    return archive


def prepare_artex_images(lock, artex_lock):
    """Build or reuse the four BaaRai/ARTEX images from the verified main tarball."""
    expected_arch = lock["platform"].split("/")[1]
    commit = artex_lock["commit"]
    source_digest = artex_lock["source_sha256"]
    built_images = {}
    missing = []
    for name in ARTEX_REQUIRED_IMAGES:
        spec = artex_lock["images"][name]
        inspected = command(["docker", "image", "inspect", spec["image_tag"]],
                            check=False, quiet=True)
        if inspected.returncode == 0:
            image = json.loads(inspected.stdout)[0]
            labels = (image.get("Config") or {}).get("Labels") or {}
            if (image.get("Architecture") == expected_arch
                    and labels.get("kunato.artex.commit") == commit
                    and labels.get("kunato.artex.source_sha256") == source_digest):
                built_images[name] = {
                    "reference": spec["image_tag"],
                    "id": image["Id"],
                    "dockerfile": spec["dockerfile"],
                    "architecture": image["Architecture"],
                    "commit": commit,
                    "source_sha256": source_digest,
                }
                continue
        missing.append(name)
    if missing:
        archive = ensure_artex_archive(artex_lock)
        build_context = WORK / f".artex-build-{commit[:12]}-{uuid.uuid4().hex[:8]}"
        try:
            extract_artex_source(archive, commit, build_context, full=True)
            for name in missing:
                spec = artex_lock["images"][name]
                dockerfile = build_context / spec["dockerfile"]
                if not dockerfile.is_file():
                    raise ValueError(f"ARTEX source archive is missing {spec['dockerfile']}")
                command([
                    "docker", "build",
                    "--platform", lock["platform"],
                    "--file", str(dockerfile),
                    "--build-arg", f"ARTEX_VERSION={artex_lock['version']}",
                    "--build-arg", f"ARTEX_REVISION={commit}",
                    "--label", f"kunato.artex.commit={commit}",
                    "--label", f"kunato.artex.source_sha256={source_digest}",
                    "--tag", spec["image_tag"],
                    str(build_context),
                ], timeout=1800)
                image = json.loads(
                    command(["docker", "image", "inspect", spec["image_tag"]]).stdout)[0]
                if image["Architecture"] != expected_arch:
                    raise ValueError(
                        f"Prepared ARTEX image {name} does not match the selected platform")
                built_images[name] = {
                    "reference": spec["image_tag"],
                    "id": image["Id"],
                    "dockerfile": spec["dockerfile"],
                    "architecture": image["Architecture"],
                    "commit": commit,
                    "source_sha256": source_digest,
                }
        finally:
            shutil.rmtree(build_context, ignore_errors=True)
    return built_images


def command(args, *, env=None, timeout=60, check=True, log=None, quiet=False,
            stdin_text=None):
    if not quiet:
        print("+ " + " ".join(str(arg) for arg in args), flush=True)
    run_kwargs = dict(cwd=ROOT, env=env,
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      text=True, timeout=timeout, check=False)
    if stdin_text is None:
        run_kwargs["stdin"] = subprocess.DEVNULL
    else:
        run_kwargs["input"] = stdin_text
    result = subprocess.run([str(arg) for arg in args], **run_kwargs)
    if COMMAND_JOURNAL and not quiet:
        with COMMAND_JOURNAL.open("a") as journal:
            journal.write(json.dumps({"argv": [str(arg) for arg in args], "exit_code": result.returncode}) + "\n")
    if log:
        log.write_text(result.stdout)
        log.with_suffix(log.suffix + ".stderr").write_text(result.stderr)
    if check and result.returncode:
        raise RuntimeError(f"Command exited {result.returncode}: {args}\n{result.stderr[-4000:]}\n{result.stdout[-2000:]}")
    return result


def interactive_command(args):
    print("+ " + " ".join(str(arg) for arg in args), flush=True)
    result = subprocess.run([str(arg) for arg in args], cwd=ROOT, check=False)
    if COMMAND_JOURNAL:
        with COMMAND_JOURNAL.open("a") as journal:
            journal.write(json.dumps({"argv": [str(arg) for arg in args],
                                      "exit_code": result.returncode}) + "\n")
    return result


def manual_terminate(signum, frame):
    raise KeyboardInterrupt


def prepare():
    lock = json.loads((LAB / "artifacts.lock.json").read_text())
    if lock["schema_version"] != 1 or any(not re.search(r"@sha256:[a-f0-9]{64}$", image)
                                          for image in lock["images"].values()):
        raise ValueError("Image lock must use schema 1 and immutable image digests")
    artex_lock = validate_artex_lock(lock)
    fixture = lock["fixtures"]["httpd_cve_2021_41773"]
    fixture_dir = ROOT / fixture["build_context"]
    if tree_hash(fixture_dir) != fixture["source_sha256"]:
        raise ValueError("CVE fixture sources changed; update artifacts.lock.json")
    if sha256(ROOT / fixture["template"]) != fixture["template_sha256"]:
        raise ValueError("Nuclei template changed; update artifacts.lock.json")
    PREPARED.mkdir(parents=True, exist_ok=True)
    command(["docker", "version", "--format", "{{.Server.Version}}"])
    images = {}
    for name, reference in lock["images"].items():
        inspected = command(["docker", "image", "inspect", reference], check=False)
        if inspected.returncode:
            command(["docker", "pull", "--platform", lock["platform"], reference], timeout=900)
            inspected = command(["docker", "image", "inspect", reference])
        image = json.loads(inspected.stdout)[0]
        if image["Architecture"] != lock["platform"].split("/")[1]:
            raise ValueError("Prepared image does not match the selected platform")
        images[name] = {"reference": reference, "id": image["Id"],
                        "digests": image.get("RepoDigests", []), "architecture": image["Architecture"]}
    tools = {}
    for name, tool in lock.get("tools", {}).items():
        binary = PREPARED / name
        if not binary.exists() or sha256(binary) != tool["binary_sha256"]:
            archive = WORK / f"{name}-{tool['sha256'][:16]}.tar.gz"
            if not archive.exists() or sha256(archive) != tool["sha256"]:
                download(tool["url"], archive)
            if sha256(archive) != tool["sha256"]:
                raise ValueError(f"Downloaded {name} archive does not match the lock")
            with tarfile.open(archive, "r:gz") as bundle:
                member = bundle.getmember(name)
                if not member.isfile():
                    raise ValueError(f"{name} archive does not contain a regular file")
                source = bundle.extractfile(member)
                if source is None:
                    raise ValueError(f"Cannot read {name} from its archive")
                binary.write_bytes(source.read())
            binary.chmod(0o755)
        if sha256(binary) != tool["binary_sha256"]:
            raise ValueError(f"Prepared {name} binary does not match the lock")
        tools[name] = {"version": tool["version"], "url": tool["url"],
                       "sha256": tool["sha256"], "binary_sha256": tool["binary_sha256"]}
    artex_dir = PREPARED / "artex" / artex_lock["version"]
    try:
        prepared_artex(lock)
    except ValueError:
        archive = ensure_artex_archive(artex_lock)
        extract_artex_source(archive, artex_lock["commit"], artex_dir)
    prepared_artex(lock)
    artex_images = prepare_artex_images(lock, artex_lock)
    command(["docker", "build", "--platform", lock["platform"], "--network", "none",
             "--build-arg", f"BASE={lock['images'][fixture['base_image']]}",
             "--tag", fixture["image_tag"], str(fixture_dir)], timeout=600)
    built = json.loads(command(["docker", "image", "inspect", fixture["image_tag"]]).stdout)[0]
    if tree_hash(fixture_dir) != fixture["source_sha256"]:
        raise ValueError("CVE fixture sources changed during the build; repeat prepare")
    fixtures = {"httpd_cve_2021_41773": {
        "reference": fixture["image_tag"], "id": built["Id"],
        "source_sha256": fixture["source_sha256"],
        "template_sha256": fixture["template_sha256"],
        "base_reference": lock["images"][fixture["base_image"]],
    }}
    source_before = source_hash()
    command(["cargo", "build", "--release", "--locked"], timeout=900)
    command(["cargo", "build", "--release", "--locked", "--example", "h3probe"], timeout=900)
    if source_hash() != source_before:
        raise ValueError("Rust sources changed during the build; repeat prepare")
    shutil.copy2(ROOT / "target/release/kunato", PREPARED / "kunato")
    shutil.copy2(ROOT / "target/release/examples/h3probe", PREPARED / "h3probe")
    manifest = {"schema_version": 1, "platform": lock["platform"], "images": images,
                "fixtures": fixtures, "tools": tools, "tool_versions": lock["tool_versions"],
                "artex": artex_lock,
                "artex_images": artex_images,
                "binary_sha256": sha256(PREPARED / "kunato"),
                "h3probe_sha256": sha256(PREPARED / "h3probe"),
                "source_sha256": source_hash(),
                "lock_sha256": sha256(LAB / "artifacts.lock.json")}
    write_json(PREPARED / "manifest.json", manifest)
    print(f"Prepared inputs: {PREPARED}")


def prepared_inputs():
    manifest = json.loads((PREPARED / "manifest.json").read_text())
    lock = json.loads((LAB / "artifacts.lock.json").read_text())
    if manifest["lock_sha256"] != sha256(LAB / "artifacts.lock.json"):
        raise ValueError("Image lock changed; run prepare")
    if (manifest["source_sha256"] != source_hash()
            or manifest["binary_sha256"] != sha256(PREPARED / "kunato")
            or manifest.get("h3probe_sha256") != sha256(PREPARED / "h3probe")):
        raise ValueError("Kunato sources or probes changed; run prepare")
    for image in manifest["images"].values():
        command(["docker", "image", "inspect", image["id"]])
    for name, tool in lock.get("tools", {}).items():
        binary = PREPARED / name
        if not binary.exists() or sha256(binary) != tool["binary_sha256"]:
            raise ValueError(f"Prepared {name} is missing or stale; run prepare")
    fixture = manifest["fixtures"]["httpd_cve_2021_41773"]
    locked_fixture = lock["fixtures"]["httpd_cve_2021_41773"]
    command(["docker", "image", "inspect", fixture["id"]])
    if (tree_hash(ROOT / locked_fixture["build_context"]) != locked_fixture["source_sha256"]
            or sha256(ROOT / locked_fixture["template"]) != locked_fixture["template_sha256"]):
        raise ValueError("Lab fixture or template changed; run prepare")
    if fixture["source_sha256"] != locked_fixture["source_sha256"]:
        raise ValueError("Prepared CVE fixture is stale; run prepare")
    if manifest.get("artex") != lock.get("artex"):
        raise ValueError("Prepared ARTEX inputs do not match the lock; run prepare")
    prepared_artex(lock)
    artex_images = manifest.get("artex_images")
    if not isinstance(artex_images, dict) or set(artex_images) != set(ARTEX_REQUIRED_IMAGES):
        raise ValueError("Prepared ARTEX images are missing; run prepare")
    for name in ARTEX_REQUIRED_IMAGES:
        entry = artex_images[name]
        locked = lock["artex"]["images"][name]
        if (entry.get("reference") != locked["image_tag"]
                or entry.get("commit") != lock["artex"]["commit"]
                or entry.get("source_sha256") != lock["artex"]["source_sha256"]):
            raise ValueError(f"Prepared ARTEX image {name} is stale; run prepare")
        command(["docker", "image", "inspect", entry["id"]])
    return manifest


def make_config(source, upstream="http://origin:8080", protection=None, timeouts=None):
    # Keep the lab baseline deterministic: the dedicated hardening and graphql
    # suites enable the engine defaults they exercise.
    source = source.replace(
        "    block_introspection: true", "    block_introspection: false")
    source = source.replace(
        "    duplicate_parameters:\n      enabled: true",
        "    duplicate_parameters:\n      enabled: false")
    source = source.replace(
        "    cache_deception:\n      enabled: true",
        "    cache_deception:\n      enabled: false")
    # The example has a stable two-level category layout; fail if it changes.
    if source.count("  - name: trusted-sources\n") != 1:
        raise ValueError("Expected one trusted-sources category in the example")
    source, count = re.subn(r"(?ms)^  - name: trusted-sources\n.*?(?=^  - name: |^\S)", "", source, count=1)
    if count != 1:
        raise ValueError("Could not remove trusted-sources")
    source, count = re.subn(r"(?m)^listen: .*", "listen: 0.0.0.0:8080", source)
    if count != 1:
        raise ValueError("Expected one listener")
    source, count = re.subn(r"(?m)^upstream: .*", f"upstream: {upstream}", source)
    if count != 1:
        raise ValueError("Expected one upstream")
    if protection is not None:
        source, count = re.subn(r"(?ms)^protection:\n.*?(?=^\S)", protection, source, count=1)
        if count != 1:
            raise ValueError("Expected one protection block")
    if timeouts is not None:
        source, count = re.subn(r"(?ms)^timeouts:\n(?:  [^\n]*\n)+", timeouts, source, count=1)
        if count != 1:
            raise ValueError("Expected one timeouts block")
    return source


def inject_client_ip_config(source, gateway_ip, *, header="x-real-ip"):
    """Append a scoped client_ip policy trusting only the lab front gateway."""
    if re.search(r"(?m)^client_ip:", source):
        raise ValueError("Configuration already defines a client_ip block")
    address = ipaddress.ip_address(str(gateway_ip).strip())
    prefix = 32 if address.version == 4 else 128
    header_name = str(header).strip().lower()
    if header_name not in {"x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip"}:
        raise ValueError(f"Unsupported client_ip header: {header!r}")
    suffix = "" if source.endswith("\n") else "\n"
    return (
        f"{source}{suffix}\nclient_ip:\n"
        f"  trusted_proxies:\n"
        f"    - {address}/{prefix}\n"
        f"  header: {header_name}\n"
    )


# Placements are limited to the request parts each rule class inspects: SQL
# injection matches query, body, and cookies; XSS matches query, body, and
# headers; traversal matches query and body. Encoders are limited to forms whose
# decoded value is still the attack: percent encoding is decoded by form and
# JSON applications and by the cookie matcher, and JSON \u escapes are decoded
# by the body inspector. Base64, XML entities, and JSUnicode outside JSON change
# the value the origin receives, so asserting a block for them would report a
# false detection gap.
GOTESTWAF_SWEEPS = {
    "sql-injection": ("query", "form", "json", "cookie"),
    "xss": ("query", "form", "json", "header", "cookie"),
    "path-traversal": ("query", "form", "json"),
}
GOTESTWAF_ENCODERS = {
    "query": ("Plain",),
    "form": ("Plain", "URL"),
    "json": ("Plain", "JSUnicode"),
    "header": ("Plain",),
    "cookie": ("Plain", "URL"),
}
GOTESTWAF_PAYLOAD_HEADER = "X-Kunato-Lab-Payload"
GOTESTWAF_COOKIE_PREFIX = "session=lab-session"
_GO_PATH_SAFE = "$&+:=@-._~"


def go_path_escape(value):
    """Escape one path segment the way Go's url.PathEscape does."""
    return quote(value, safe=_GO_PATH_SAFE)


def go_js_unicode(value):
    """Encode UTF-16BE code units the way goTestWAF's JSUnicode encoder does."""
    encoded = value.encode("utf-16-be")
    return "".join(f"\\u{encoded[index]:02x}{encoded[index + 1]:02x}"
                   for index in range(0, len(encoded), 2))


def gotestwaf_payload(case):
    """Return the parameter name and attack value a smoke case carries."""
    if "body" in case:
        name, separator, value = case["body"].partition("=")
        if separator and name and all(character.isalnum() or character in "_-" for character in name):
            return name, value
        return "q", case["body"]
    pairs = parse_qsl(urlsplit(case["target"]).query, keep_blank_values=True)
    if len(pairs) != 1:
        raise ValueError("Sweep cases must carry exactly one query parameter")
    return pairs[0]


def gotestwaf_variant(case, name, payload, placement, encoder):
    case_id = f"{case['id']}--{placement}-{encoder.lower()}"
    request = {"method": "POST" if placement in {"form", "json"} else "GET",
               "path": f"/case/{case_id}", "headers": {}, "body": ""}
    if placement == "query":
        request["path"] += "?" + name + "={{payload}}"
    elif placement == "form":
        request["headers"] = {"Content-Type": "application/x-www-form-urlencoded"}
        request["body"] = name + "={{payload}}"
    elif placement == "json":
        request["headers"] = {"Content-Type": "application/json"}
        request["body"] = '{"%s":"{{payload}}"}' % name
    elif placement == "header":
        request["headers"] = {GOTESTWAF_PAYLOAD_HEADER: "{{payload}}"}
    elif placement == "cookie":
        request["headers"] = {"Cookie": GOTESTWAF_COOKIE_PREFIX + "; " + name + "={{payload}}"}
    else:
        raise ValueError(f"Unknown goTestWAF placement: {placement}")
    return {"id": case_id, "expect": case["expect"], "placement": placement,
            "encoder": encoder, "name": name, "payload": payload, **request}


def gotestwaf_variants(cases):
    """Expand sweep cases into one goTestWAF case per encoder and placement."""
    variants = []
    for case in cases:
        sweep = case.get("sweep")
        if sweep is None:
            continue
        if sweep not in GOTESTWAF_SWEEPS:
            raise ValueError(f"Unknown goTestWAF sweep class: {sweep}")
        name, payload = gotestwaf_payload(case)
        if not payload:
            raise ValueError("Sweep cases must carry a payload")
        for placement in GOTESTWAF_SWEEPS[sweep]:
            for encoder in GOTESTWAF_ENCODERS[placement]:
                variants.append(gotestwaf_variant(case, name, payload, placement, encoder))
    if not variants:
        raise ValueError("Sweep cases produced no goTestWAF variants")
    return variants


def gotestwaf_wire(variant):
    """Return the exact target, body, payload header, and cookie the tool sends."""
    payload = variant["payload"]
    encoded = {"Plain": payload, "URL": go_path_escape(payload),
               "JSUnicode": go_js_unicode(payload)}[variant["encoder"]]
    if variant["placement"] == "query":
        return f"/case/{variant['id']}?{variant['name']}={go_path_escape(payload)}", "", "", ""
    return (variant["path"], variant["body"].replace("{{payload}}", encoded),
            encoded if variant["placement"] == "header" else "",
            variant["headers"].get("Cookie", "").replace("{{payload}}", encoded))


def verify_gotestwaf_wire(variants, origin):
    """Require every expected request to reach the origin unchanged."""
    receipts = {}
    for event in origin:
        if event.get("event") == "completed":
            receipts.setdefault(urlsplit(event.get("target", "")).path, []).append(event)
    for variant in variants:
        events = receipts.get(f"/case/{variant['id']}", [])
        if len(events) != 1:
            raise ValueError(f"Expected one origin receipt for {variant['id']}")
        event = events[0]
        target, body, payload_header, cookie = gotestwaf_wire(variant)
        if event.get("method") != variant["method"]:
            raise ValueError(f"goTestWAF changed the method for {variant['id']}")
        if event.get("target") != target:
            raise ValueError(f"goTestWAF changed the target for {variant['id']}")
        if event.get("body_sha256") != hashlib.sha256(body.encode()).hexdigest():
            raise ValueError(f"goTestWAF changed the body for {variant['id']}")
        if event.get("payload_header") != payload_header:
            raise ValueError(f"goTestWAF changed the payload header for {variant['id']}")
        if event.get("cookie") != cookie:
            raise ValueError(f"goTestWAF changed the cookie for {variant['id']}")
        if event.get("user_agent") != USER_AGENT:
            raise ValueError(f"goTestWAF changed the user agent for {variant['id']}")


def write_gotestwaf_cases(destination, cases):
    """Write one goTestWAF case per encoder and placement variant."""
    # JSON is a YAML subset accepted by goTestWAF; no Python YAML dependency.
    for variant in gotestwaf_variants(cases):
        directory = destination / ("attacks" if variant["expect"] == "block" else "false-pos")
        directory.mkdir(parents=True, exist_ok=True)
        request = {key: variant[key] for key in ("method", "path", "headers", "body")}
        data = {"payload": [variant["payload"]], "encoder": [variant["encoder"]],
                "type": "Kunato sweep", "placeholder": [{"RawRequest": request}]}
        write_json(directory / (variant["id"] + ".yml"), data)


class SandboxSuite:
    def __init__(self, run_dir):
        self.run_dir = run_dir
        self.input = run_dir / "input"
        self.manifest = json.loads((run_dir / "manifest.json").read_text())
        self.project = self.manifest["project"]
        if self.project != "kunato-lab-" + run_dir.name.lower():
            raise ValueError("Manifest project does not identify this lab run")
        self.env = {**os.environ, "LAB_INPUT": str(self.input),
                    "LAB_PLATFORM": self.manifest["platform"], "LAB_NONCE": "unstarted",
                    "LAB_CONFIG": "rules-origin.yaml",
                    "LAB_DISABLE_PROTECTION": "1",
                    "LAB_DVWA_DISABLE_AUTH": "true",
                    "LAB_PYTHON_IMAGE": self.manifest["images"]["python"]["id"],
                    "LAB_GOTESTWAF_IMAGE": self.manifest["images"]["gotestwaf"]["id"],
                    "LAB_MARIADB_IMAGE": self.manifest["images"]["mariadb"]["id"],
                    "LAB_DVWA_IMAGE": self.manifest["images"]["dvwa"]["id"],
                    "LAB_JUICE_SHOP_IMAGE": self.manifest["images"].get("juice_shop", {}).get("id", ""),
                    "LAB_SQLMAP_IMAGE": self.manifest["images"]["sqlmap"]["id"],
                    "LAB_NUCLEI_IMAGE": self.manifest["images"]["nuclei"]["id"],
                    "LAB_ZAP_IMAGE": self.manifest["images"]["zap"]["id"],
                    "LAB_CRS_IMAGE": self.manifest["images"]["crs"]["id"],
                    "LAB_K6_IMAGE": self.manifest["images"]["k6"]["id"],
                    "LAB_CVE_IMAGE": self.manifest["fixtures"]["httpd_cve_2021_41773"]["id"]}
        self.base = ["docker", "compose", "--project-name", self.project,
                     "--file", str(self.input / "lab/compose.yaml")]

    def compose(self, *args, **kwargs):
        return command([*self.base, *args], env=self.env, **kwargs)

    def front_network(self):
        return f"{self.project}_front"

    def network_gateway(self, network):
        inspected = json.loads(command(["docker", "network", "inspect", network]).stdout)[0]
        configs = (inspected.get("IPAM") or {}).get("Config") or []
        for entry in configs:
            gateway = str(entry.get("Gateway") or "").strip()
            if not gateway:
                continue
            try:
                address = ipaddress.ip_address(gateway)
            except ValueError:
                continue
            if address.version == 4:
                return str(address)
        raise ValueError(f"Docker network {network} has no IPv4 gateway")

    def prepare_multi_ip_config(self, config, *, header="x-real-ip"):
        """Create the front network and generate a gateway-trusted config."""
        self.compose("up", "--no-start", "kunato")
        gateway = self.network_gateway(self.front_network())
        source = (self.input / "config" / config).read_text()
        multi_name = f"multiip-{config}"
        (self.input / "config" / multi_name).write_text(
            inject_client_ip_config(source, gateway, header=header)
        )
        return multi_name, gateway

    def probe(self, service, mode, log=None, check=True, extra=()):
        result = self.compose("run", "--rm", "--no-deps", "-T", service, mode, *extra,
                              check=check, log=log)
        if mode in {"cases", "raw"}:
            return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        if not result.stdout.strip():
            return {"probe_error": result.stderr[-1000:] or f"probe exited {result.returncode}"}
        try:
            return json.loads(result.stdout)
        except ValueError:
            return {"probe_error": result.stdout[-1000:] or result.stderr[-1000:]
                    or f"probe exited {result.returncode}"}

    def probe_exec(self, service, mode, extra=()):
        result = self.compose("exec", "-T", service, "python3", "-B", "/lab/probe.py",
                              mode, *extra, check=False)
        if not result.stdout.strip():
            return {"probe_error": result.stderr[-1000:] or f"probe exited {result.returncode}"}
        return json.loads(result.stdout)

    def logs(self, phase):
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        for service in ("origin", "kunato"):
            self.compose("logs", "--no-color", "--no-log-prefix", service, log=directory / f"{service}.jsonl")
        self.compose("ps", "--all", "--format", "json", log=directory / "containers.json")
        return read_jsonl(directory / "origin.jsonl"), read_jsonl(directory / "kunato.jsonl")

    def raw_logs(self, phase, service):
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        path = directory / f"{service}.log"
        self.compose("logs", "--no-color", "--no-log-prefix", service, log=path)
        return path.read_text()

    def reset_origin(self, phase, framing="reject", *, config="rules-origin.yaml",
                     disable_protection=True):
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_ORIGIN_FRAMING"] = framing
        self.env["LAB_CONFIG"] = config
        self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "origin", "kunato")
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        for _ in range(50):
            health = self.probe("client", "health", check=False,
                                extra=("--path", "/health", "--status", "200", "--nonce", nonce))
            if health.get("status") == 200 and health.get("origin") == nonce:
                write_json(directory / "health-before.json", health)
                write_json(directory / "attempt.json", {"nonce": nonce, "framing": framing})
                return nonce
            time.sleep(0.2)
        raise RuntimeError("Kunato/origin did not become ready")

    def reset_posture(self, *, config="rules-pentest.yaml", disable_protection=True,
                      config_override=None):
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_CONFIG"] = config_override or config
        self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "posture", "kunato")
        directory = self.run_dir / "manual"
        directory.mkdir(exist_ok=True)
        for _ in range(50):
            health = self.probe("client", "health", check=False,
                                extra=("--path", "/health", "--status", "200", "--nonce", nonce))
            if health.get("status") == 200 and health.get("origin") == nonce:
                write_json(directory / "health-before.json", health)
                write_json(directory / "attempt.json", {"nonce": nonce, "config": config})
                return nonce
            time.sleep(0.2)
        raise RuntimeError("Kunato/posture did not become ready")

    def wait_health(self, phase, service, extra, *, nonce=None, status=200, body=None):
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        health = {}
        for _ in range(50):
            health = self.probe(service, "health", check=False, extra=tuple(extra))
            ok = health.get("status") == status
            if nonce:
                ok = ok and health.get("origin") == nonce
            if body:
                ok = ok and body in health.get("response", "")
            if ok:
                write_json(directory / "health-before.json", health)
                return health
            time.sleep(0.2)
        write_json(directory / "health-before.json", health)
        raise RuntimeError(f"{service} did not become ready for {phase}: {json.dumps(health)}")

    def preflight(self, service, extra=()):
        rendered = json.loads(self.compose("config", "--format", "json").stdout)
        for network in rendered["networks"].values():
            if not network.get("internal"):
                raise ValueError("Lab network has external connectivity")
            actual = command(["docker", "network", "inspect", network["name"]], check=False)
            if actual.returncode == 0 and not json.loads(actual.stdout)[0]["Internal"]:
                raise ValueError("Live Docker network is not internal")
        for service_config in rendered["services"].values():
            if service_config.get("ports") or service_config.get("privileged") or service_config.get("network_mode"):
                raise ValueError("Lab services cannot publish ports or use privileged/host networking")
        write_json(self.run_dir / "compose.json", rendered)
        targets = []
        for name in (service, *extra):
            container_id = self.compose("ps", "-q", name).stdout.strip()
            if not container_id:
                raise ValueError(f"Fixture service {name} is not running")
            container = json.loads(command(["docker", "inspect", container_id]).stdout)[0]
            for network in container["NetworkSettings"]["Networks"].values():
                if network.get("IPAddress"):
                    targets.append((name, network["IPAddress"]))
        isolation_args = []
        for name, address in targets:
            isolation_args += ["--forbidden-host", name, "--forbidden-ip", address]
        isolation = self.probe("client", "isolation", extra=tuple(isolation_args))
        write_json(self.run_dir / "isolation.json", isolation)
        if not isolation.get("isolation_ok"):
            raise ValueError("Network isolation preflight failed")

    def manual_preflight(self):
        rendered = json.loads(self.compose("config", "--format", "json").stdout)
        for network in rendered["networks"].values():
            if not network.get("internal"):
                raise ValueError("Lab network has external connectivity")
            actual = command(["docker", "network", "inspect", network["name"]], check=False)
            if actual.returncode == 0 and not json.loads(actual.stdout)[0]["Internal"]:
                raise ValueError("Live Docker network is not internal")
        for service_config in rendered["services"].values():
            if (service_config.get("ports") or service_config.get("privileged")
                    or service_config.get("network_mode")):
                raise ValueError("Lab services cannot publish ports or use privileged/host networking")
        write_json(self.run_dir / "manual-compose.json", rendered)

    def healthy(self, phase, *, path="/health", status=200, nonce=None, body=None,
                service="client", exec=False):
        extra = ("--path", path, "--status", str(status),
                 *(("--nonce", nonce) if nonce else ()))
        health = (self.probe_exec(service, "health", extra=extra) if exec
                  else self.probe(service, "health", extra=extra))
        (self.run_dir / phase).mkdir(parents=True, exist_ok=True)
        write_json(self.run_dir / phase / "health-after.json", health)
        if health.get("status") != status or (body and body not in health.get("response", "")):
            raise ValueError("Normal probe failed after suite")
        if nonce and health.get("origin") != nonce:
            raise ValueError("Normal probe used another origin attempt")
        metrics = self.compose("exec", "-T", "kunato", "python3", "-B", "/lab/probe.py", "metrics")
        (self.run_dir / phase / "metrics.json").write_text(metrics.stdout)
        return health

    def replay(self):
        cases = json.loads((self.input / "lab/cases/smoke.json").read_text())
        control_nonce = self.reset_origin("control")
        self.preflight("origin")
        controls = self.probe("control", "cases", log=self.run_dir / "control/probes.jsonl")
        control_origin, _ = self.logs("control")
        verify_origin(control_origin, control_nonce)
        for case, observation in zip(cases, controls, strict=True):
            observation["validated"] = origin_response(case, observation, control_nonce)
        if not all(observation["validated"] for observation in controls):
            raise ValueError("Direct receipt controls failed")
        write_json(self.run_dir / "control/validated.json", controls)
        nonce = self.reset_origin("replay")
        results = self.probe("client", "cases", log=self.run_dir / "replay/probes.jsonl")
        self.healthy("replay", nonce=nonce)
        origin, waf = self.logs("replay")
        verdicts = judge_replay(cases, controls, results, origin, waf, nonce)
        return summarize(verdicts)

    def benign(self):
        cases = json.loads((self.input / "lab/cases/benign.json").read_text())
        control_nonce = self.reset_origin("benign-control")
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/cases/benign.json"),
                              log=self.run_dir / "benign-control/probes.jsonl")
        control_origin, _ = self.logs("benign-control")
        verify_origin(control_origin, control_nonce)
        for case, observation in zip(cases, controls, strict=True):
            observation["validated"] = origin_response(case, observation, control_nonce)
        if not all(observation["validated"] for observation in controls):
            raise ValueError("Direct benign controls failed")
        write_json(self.run_dir / "benign-control/validated.json", controls)
        nonce = self.reset_origin("benign")
        results = self.probe("client", "cases",
                             extra=("--cases", "/lab/cases/benign.json"),
                             log=self.run_dir / "benign/probes.jsonl")
        self.healthy("benign", nonce=nonce)
        origin, waf = self.logs("benign")
        return summarize(judge_replay(cases, controls, results, origin, waf, nonce))

    def mutations(self):
        cases = json.loads((self.input / "lab/plans/mutations.json").read_text())
        control_nonce = self.reset_origin("mutations-control")
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/plans/mutations.json"),
                              log=self.run_dir / "mutations-control/probes.jsonl")
        control_origin, _ = self.logs("mutations-control")
        verify_origin(control_origin, control_nonce)
        for case, observation in zip(cases, controls, strict=True):
            observation["validated"] = origin_response(case, observation, control_nonce)
        if not all(observation["validated"] for observation in controls):
            raise ValueError("Direct mutation controls failed")
        write_json(self.run_dir / "mutations-control/validated.json", controls)
        nonce = self.reset_origin("mutations")
        results = self.probe("client", "cases",
                             extra=("--cases", "/lab/plans/mutations.json"),
                             log=self.run_dir / "mutations/probes.jsonl")
        self.healthy("mutations", nonce=nonce)
        origin, waf = self.logs("mutations")
        return judge_mutations(cases, controls, results, origin, waf, nonce)

    def surface(self, name, config="rules-origin.yaml"):
        cases_path = self.input / f"lab/cases/{name}.json"
        cases = json.loads(cases_path.read_text())
        validate_cases(cases)
        control_nonce = self.reset_origin(f"{name}-control", config=config)
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", f"/lab/cases/{name}.json"),
                              log=self.run_dir / f"{name}-control/probes.jsonl")
        control_origin, _ = self.logs(f"{name}-control")
        verify_origin(control_origin, control_nonce)
        for case, observation in zip(cases, controls, strict=True):
            observation["validated"] = origin_response(case, observation, control_nonce)
        if not all(observation["validated"] for observation in controls):
            raise ValueError(f"Direct {name} controls failed")
        write_json(self.run_dir / f"{name}-control/validated.json", controls)
        nonce = self.reset_origin(name, config=config)
        results = self.probe("client", "cases",
                             extra=("--cases", f"/lab/cases/{name}.json"),
                             log=self.run_dir / f"{name}/probes.jsonl")
        self.healthy(name, nonce=nonce)
        origin, waf = self.logs(name)
        return summarize(judge_replay(cases, controls, results, origin, waf, nonce))

    def jwt_policy(self):
        return self.surface("jwt", config="rules-jwt.yaml")

    def graphql(self):
        return self.surface("graphql", config="rules-graphql.yaml")

    def hardening(self):
        return self.surface("hardening", config="rules-hardening.yaml")

    def response_leaks(self):
        cases = json.loads((self.input / "lab/cases/response-leaks.json").read_text())
        validate_cases(cases)
        control_nonce = self.reset_origin("response-control")
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/cases/response-leaks.json"),
                              log=self.run_dir / "response-control/probes.jsonl")
        control_origin, _ = self.logs("response-control")
        verify_origin(control_origin, control_nonce)
        write_json(self.run_dir / "response-control/validated.json", controls)
        nonce = self.reset_origin("response")
        results = self.probe("client", "cases",
                             extra=("--cases", "/lab/cases/response-leaks.json"),
                             log=self.run_dir / "response/probes.jsonl")
        self.healthy("response", nonce=nonce)
        origin, waf = self.logs("response")
        return summarize(judge_response_leaks(cases, controls, results, origin, waf, nonce))

    def reset_vuln(self, phase):
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_CONFIG"] = "rules-vuln.yaml"
        self.env["LAB_DISABLE_PROTECTION"] = "1"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "vuln", "kunato")
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        for _ in range(50):
            health = self.probe("control", "health", check=False,
                                extra=("--host", "vuln", "--path", "/health",
                                       "--status", "200", "--nonce", nonce))
            if health.get("status") == 200 and health.get("origin") == nonce:
                write_json(directory / "health-before.json", health)
                write_json(directory / "attempt.json", {"nonce": nonce})
                return nonce
            time.sleep(0.2)
        raise RuntimeError("Vulnerable fixture did not become ready")

    def ssrf_xxe(self):
        cases = json.loads((self.input / "lab/cases/ssrf-xxe.json").read_text())
        validate_cases(cases)
        self.reset_vuln("ssrf-xxe-control")
        self.preflight("vuln")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/cases/ssrf-xxe.json",
                                     "--host", "vuln"),
                              log=self.run_dir / "ssrf-xxe-control/probes.jsonl")
        nonce = self.reset_vuln("ssrf-xxe")
        results = self.probe("client", "cases",
                             extra=("--cases", "/lab/cases/ssrf-xxe.json"),
                             log=self.run_dir / "ssrf-xxe/probes.jsonl")
        self.healthy("ssrf-xxe", nonce=nonce)
        directory = self.run_dir / "ssrf-xxe"
        self.compose("logs", "--no-color", "--no-log-prefix", "vuln",
                     log=directory / "vuln.log")
        self.compose("logs", "--no-color", "--no-log-prefix", "kunato",
                     log=directory / "kunato.jsonl")
        waf = read_jsonl(directory / "kunato.jsonl")
        return summarize(judge_exploit_canary(cases, controls, results, waf))

    def global_auth(self):
        cases = json.loads((self.input / "lab/cases/global-auth.json").read_text())
        validate_cases(cases)
        control_nonce = self.reset_origin("global-auth-control",
                                          config="rules-global-auth.yaml")
        self.preflight("origin")
        control_results = self.probe("control", "cases",
                                      extra=("--cases", "/lab/cases/global-auth.json"),
                                      log=self.run_dir / "global-auth-control/probes.jsonl")
        control = control_results[0]
        control_origin, _ = self.logs("global-auth-control")
        verify_origin(control_origin, control_nonce)
        if not origin_response(cases[0], control, control_nonce):
            raise ValueError("Global-auth direct control failed")
        write_json(self.run_dir / "global-auth-control/validated.json", control)

        nonce = self.reset_origin("global-auth", config="rules-global-auth.yaml",
                                  disable_protection=False)
        failures = []
        for service in ("client", "client-b"):
            for _ in range(3):
                failures.append(self.probe(
                    service, "cases",
                    extra=("--cases", "/lab/cases/global-auth.json"),
                    log=self.run_dir / f"global-auth/failure-{len(failures)}.jsonl")[0])
        blocked = self.probe("client", "cases",
                             extra=("--cases", "/lab/cases/global-auth.json"),
                             log=self.run_dir / "global-auth/blocked.jsonl")[0]
        self.healthy("global-auth", nonce=nonce)
        origin, waf = self.logs("global-auth")
        return judge_global_auth(control, failures, blocked, waf)

    def scraping(self):
        cases = json.loads((self.input / "lab/cases/scraping.json").read_text())
        validate_cases(cases)
        control_nonce = self.reset_origin("scraping-control",
                                          config="rules-scraping.yaml")
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/cases/scraping.json"),
                              log=self.run_dir / "scraping-control/probes.jsonl")
        control_origin, _ = self.logs("scraping-control")
        verify_origin(control_origin, control_nonce)
        nonce = self.reset_origin("scraping", config="rules-scraping.yaml",
                                  disable_protection=False)
        self.compose("up", "-d", "normal")
        results = self.probe("client", "cases",
                             extra=("--cases", "/lab/cases/scraping.json"),
                             log=self.run_dir / "scraping/probes.jsonl")
        self.healthy("scraping", service="normal", exec=True, nonce=nonce)
        origin, waf = self.logs("scraping")
        return judge_scraping(controls, results, waf)

    def credential_stuffing(self):
        cases = json.loads((self.input / "lab/cases/credential-stuffing.json").read_text())
        if len(cases) != 12 or any(not case.get("username") or not case.get("password")
                                   for case in cases):
            raise ValueError("Credential-stuffing cases must contain 12 username/password attempts")
        control_nonce = self.reset_origin("credential-stuffing-control")
        self.preflight("origin")
        controls = self.probe("control", "auth-spray",
                              extra=("--cases", "/lab/cases/credential-stuffing.json"),
                              log=self.run_dir / "credential-stuffing-control/probes.jsonl")
        control_origin, _ = self.logs("credential-stuffing-control")
        verify_origin(control_origin, control_nonce)
        nonce = self.reset_origin("credential-stuffing", disable_protection=False)
        results = self.probe("client", "auth-spray",
                             extra=("--cases", "/lab/cases/credential-stuffing.json"),
                             log=self.run_dir / "credential-stuffing/probes.jsonl")
        self.healthy("credential-stuffing", nonce=nonce)
        origin, waf = self.logs("credential-stuffing")
        return judge_credential_stuffing(controls, results, waf, expected=len(cases))

    def protocol(self):
        cases = json.loads((self.input / "lab/plans/protocol.json").read_text())
        controls = []
        direct_origins = {}
        direct_nonces = {}
        for framing in ("reject", "cl", "te"):
            if not any(case.get("direct_framing", "reject") == framing for case in cases):
                continue
            phase = f"protocol-control-{framing}"
            nonce = self.reset_origin(phase, framing=framing)
            self.preflight("origin")
            results = self.probe("control", "raw",
                                 extra=("--cases", f"/lab/plans/protocol-{framing}.json"),
                                 log=self.run_dir / phase / "probes.jsonl")
            origin, _ = self.logs(phase)
            verify_origin(origin, nonce, allow_errors=True)
            controls.extend(results)
            direct_origins[framing] = origin
            direct_nonces[framing] = nonce
        nonce = self.reset_origin("protocol", framing="reject")
        results = self.probe("client", "raw",
                             extra=("--cases", "/lab/plans/protocol.json"),
                             log=self.run_dir / "protocol/probes.jsonl")
        self.healthy("protocol", nonce=nonce)
        origin, _ = self.logs("protocol")
        return judge_protocol(cases, controls, results, direct_origins, origin,
                              direct_nonces, nonce)

    def agentic(self):
        cases = json.loads((self.input / "lab/cases/agentic.json").read_text())
        validate_agentic(cases)
        control_dvwa_dir = self.run_dir / "agentic-dvwa-control"
        control_nonce = self.reset_dvwa("agentic-dvwa-control")
        self.seed_dvwa_canary(control_nonce)
        self.preflight("dvwa", ("db",))
        control_dvwa = self.probe("control", "agentic",
                                  extra=("--fixture", "dvwa", "--host", "dvwa",
                                         "--port", "80", "--canary", control_nonce),
                                  log=control_dvwa_dir / "probes.jsonl")
        write_json(control_dvwa_dir / "agentic.json", control_dvwa)
        nonce = self.reset_dvwa("agentic-dvwa")
        self.seed_dvwa_canary(nonce)
        self.preflight("dvwa", ("db",))
        self.compose("up", "-d", "normal")
        protected_dvwa = self.probe("client", "agentic",
                                    extra=("--fixture", "dvwa", "--canary", nonce),
                                    log=self.run_dir / "agentic-dvwa/probes.jsonl")
        write_json(self.run_dir / "agentic-dvwa/agentic.json", protected_dvwa)
        self.healthy("agentic-dvwa", path="/index.php", service="normal", exec=True)
        self.raw_logs("agentic-dvwa", "dvwa")
        _, waf_dvwa = self.logs("agentic-dvwa")

        control_cve_dir = self.run_dir / "agentic-cve-control"
        control_cve_nonce = self.reset_cve("agentic-cve-control")
        self.preflight("cve")
        control_cve = self.probe("control", "agentic",
                                 extra=("--fixture", "cve", "--host", "cve",
                                        "--port", "80", "--canary", control_cve_nonce),
                                 log=control_cve_dir / "probes.jsonl")
        write_json(control_cve_dir / "agentic.json", control_cve)
        cve_nonce = self.reset_cve("agentic-cve")
        self.preflight("cve")
        self.compose("up", "-d", "normal")
        protected_cve = self.probe("client", "agentic",
                                   extra=("--fixture", "cve", "--canary", cve_nonce),
                                   log=self.run_dir / "agentic-cve/probes.jsonl")
        write_json(self.run_dir / "agentic-cve/agentic.json", protected_cve)
        self.healthy("agentic-cve", path="/", service="normal", exec=True)
        self.raw_logs("agentic-cve", "cve")
        _, waf_cve = self.logs("agentic-cve")
        return judge_agentic(cases, control_dvwa, protected_dvwa,
                             control_cve, protected_cve, waf_dvwa, waf_cve)

    def stats(self):
        container = self.compose("ps", "-q", "kunato").stdout.strip()
        if not container:
            return {}
        result = command(["docker", "stats", "--no-stream", "--format", "json", container],
                         check=False)
        line = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
        try:
            return json.loads(line) if line else {}
        except ValueError:
            return {}

    def slow(self):
        nonce = self.reset_origin("slow")
        self.preflight("origin")
        before = self.stats()
        slow = self.probe("client", "slow", extra=("--connections", "8", "--hold", "2"))
        normal = self.healthy("slow", nonce=nonce)
        after = self.stats()
        origin, _ = self.logs("slow")
        return judge_slow(slow, normal, before, after)

    def availability(self):
        nonce = self.reset_origin("availability", config="rules-availability.yaml",
                                  disable_protection=False)
        self.preflight("origin")
        before = self.stats()
        slow = self.probe("client", "slow", extra=("--connections", "8", "--hold", "1"))
        time.sleep(0.5)
        slow_body = self.probe("client", "slow-body", extra=("--hold", "3"),
                               check=False)
        time.sleep(0.5)
        slow_read = self.probe("client", "slow-read", extra=("--hold", "2"),
                               check=False)
        time.sleep(0.5)
        exhaustion = self.probe("client", "exhaustion",
                                extra=("--connections", "8"), check=False)
        time.sleep(0.5)
        self.wait_active_connections(0, above=False)
        self.compose("--profile", "tools", "up", "-d", "--scale", "exhaust=4", "exhaust")
        active = self.wait_active_connections(32)
        time.sleep(2)
        global_cap = self.probe("client", "health", check=False,
                                extra=("--path", "/health", "--status", "503"))
        global_cap["active_connections"] = active
        self.compose("stop", "exhaust")
        self.compose("rm", "-f", "exhaust")
        self.wait_active_connections(0, above=False)
        upstream = self.probe("client", "upstream", check=False)
        normal = self.healthy("availability", nonce=nonce)
        after = self.stats()
        metrics_path = self.run_dir / "availability/metrics.json"
        application_metrics = (json.loads(metrics_path.read_text())
                               if metrics_path.exists() else {"response": ""})
        self.logs("availability")
        return judge_availability(slow, slow_body, slow_read, exhaustion, upstream,
                                  normal, before, after, self.restarts(),
                                  application_metrics, global_cap=global_cap)

    def active_connections(self):
        result = self.probe_exec("kunato", "metrics")
        for line in result.get("response", "").splitlines():
            if line.startswith("kunato_active_connections "):
                try:
                    return int(float(line.split(None, 1)[1]))
                except ValueError:
                    return None
        return None

    def wait_active_connections(self, target, above=True):
        for _ in range(100):
            active = self.active_connections()
            if active is not None and (active >= target if above else active <= target):
                return active
            time.sleep(0.1)
        raise RuntimeError(f"Kunato active connections did not reach {target}")

    def connect(self):
        self.env["LAB_CONFIG"] = "rules-connect.yaml"
        self.env["LAB_DISABLE_PROTECTION"] = "1"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "kunato")
        self.wait_tcp()
        before = self.stats()
        result = self.probe("client", "upstream", check=False)
        after = self.stats()
        metrics = self.probe_exec("kunato", "metrics")
        self.logs("connect")
        return judge_connect(result, before, after, self.restarts(), metrics)

    def wait_tcp(self):
        for _ in range(50):
            result = self.probe("client", "connect", check=False)
            if result.get("connected"):
                return
            time.sleep(0.2)
        raise RuntimeError("Kunato did not start listening")

    def h2(self):
        self.reset_h2()
        self.preflight("origin")
        self.compose("up", "-d", "normal")
        before = self.stats()
        normal = self.probe("client", "h2", check=False,
                            extra=("--h2-case", "normal", "--case-id", "h2-normal",
                                   "--port", "8443"))
        rapid = self.probe("client", "h2", check=False,
                           extra=("--h2-case", "rapid-reset", "--port", "8443"))
        time.sleep(0.5)
        continuation = self.probe("client", "h2", check=False,
                                  extra=("--h2-case", "continuation", "--port", "8443"))
        time.sleep(0.5)
        hpack = self.probe("client", "h2", check=False,
                           extra=("--h2-case", "hpack", "--port", "8443"))
        time.sleep(0.5)
        made = self.probe("client", "h2", check=False,
                          extra=("--h2-case", "made-you-reset", "--port", "8443"))
        independent = self.probe_exec(
            "normal", "h2",
            extra=("--h2-case", "normal", "--case-id", "h2-independent",
                   "--port", "8443"))
        after = self.stats()
        origin, _ = self.logs("h2")
        metrics = self.probe_exec("kunato", "metrics")
        return judge_h2(normal, rapid, continuation, hpack, independent, origin,
                        before, after, self.restarts(), metrics,
                        made_you_reset=made)

    def reset_h2(self):
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_CONFIG"] = "rules-h2.yaml"
        self.env["LAB_DISABLE_PROTECTION"] = "1"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "origin", "kunato")
        directory = self.run_dir / "h2"
        directory.mkdir(exist_ok=True)
        for _ in range(50):
            health = self.probe(
                "client", "h2", check=False,
                extra=("--h2-case", "normal", "--case-id", "h2-health",
                       "--port", "8443"))
            if health.get("ok"):
                time.sleep(0.2)
                origin, _ = self.logs("h2")
                try:
                    verify_origin(origin, nonce)
                except ValueError:
                    time.sleep(0.2)
                    continue
                write_json(directory / "health-before.json", health)
                write_json(directory / "attempt.json", {"nonce": nonce})
                return nonce
            time.sleep(0.2)
        raise RuntimeError("Kunato/origin did not become ready over HTTP/2")

    def binary_probe(self, service, *args):
        result = self.compose("run", "--rm", "--no-deps", "-T", service, *args,
                              check=False)
        return self.last_json(result)

    def exec_binary(self, service, *args):
        result = self.compose("exec", "-T", service, *args, check=False)
        return self.last_json(result)

    @staticmethod
    def last_json(result):
        for line in reversed(result.stdout.splitlines()):
            try:
                return json.loads(line)
            except ValueError:
                continue
        return {"probe_error": result.stderr[-1000:]
                or f"probe exited {result.returncode}"}

    @staticmethod
    def h3_args(case, case_id=None):
        args = ["--host", "app.test", "--port", "8443",
                "--cert", "/lab/fixtures/tls/ca.pem", "--case", case]
        if case_id:
            args += ["--case-id", case_id]
        return tuple(args)

    def h3(self):
        self.reset_h3()
        self.preflight("origin")
        self.compose("up", "-d", "normal")
        before = self.stats()
        normal = self.binary_probe("h3probe", *self.h3_args("normal", "h3-normal"))
        malformed = self.binary_probe("h3probe", *self.h3_args("malformed"))
        time.sleep(0.5)
        reset = self.binary_probe("h3probe", *self.h3_args("reset"))
        independent = self.binary_probe("h3probe", *self.h3_args("normal", "h3-independent"))
        after = self.stats()
        origin, _ = self.logs("h3")
        metrics = self.probe_exec("kunato", "metrics")
        return judge_h3(normal, malformed, reset, independent, origin,
                        before, after, self.restarts(), metrics)

    def reset_h3(self):
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_CONFIG"] = "rules-h3.yaml"
        self.env["LAB_DISABLE_PROTECTION"] = "1"
        self.compose("up", "-d", "--force-recreate", "--pull", "never", "origin", "kunato")
        directory = self.run_dir / "h3"
        directory.mkdir(exist_ok=True)
        last_health = {}
        for _ in range(50):
            health = self.binary_probe("h3probe", *self.h3_args("normal", "h3-health"))
            last_health = health
            write_json(directory / "probe.json", health)
            if health.get("ok"):
                time.sleep(0.2)
                origin, _ = self.logs("h3")
                try:
                    verify_origin(origin, nonce)
                except ValueError:
                    time.sleep(0.2)
                    continue
                write_json(directory / "health-before.json", health)
                write_json(directory / "attempt.json", {"nonce": nonce})
                return nonce
            time.sleep(0.2)
        raise RuntimeError(f"Kunato/origin did not become ready over HTTP/3: {last_health}")

    def backpressure(self):
        nonce = self.reset_origin("backpressure", config="rules-backpressure.yaml",
                                  disable_protection=False)
        self.preflight("origin")
        before = self.stats()
        burst = self.probe("client", "burst", check=False,
                           extra=("--requests", "100"))
        time.sleep(1.2)
        normal = self.healthy("backpressure", nonce=nonce)
        after = self.stats()
        metrics_path = self.run_dir / "backpressure/metrics.json"
        application_metrics = (json.loads(metrics_path.read_text())
                               if metrics_path.exists() else {"response": ""})
        self.logs("backpressure")
        return judge_backpressure(burst, normal, before, after, self.restarts(),
                                  application_metrics)

    def ban(self):
        nonce = self.reset_origin("ban", config="rules-ban.yaml",
                                  disable_protection=False)
        self.preflight("origin")
        self.compose("up", "-d", "normal")
        before = self.stats()
        probe = self.probe("client", "ban",
                           extra=("--requests", "10", "--hold", "3"), check=False)
        normal = self.healthy("ban", nonce=nonce, service="normal", exec=True)
        after = self.stats()
        metrics_path = self.run_dir / "ban/metrics.json"
        application_metrics = (json.loads(metrics_path.read_text())
                               if metrics_path.exists() else {"response": ""})
        self.logs("ban")
        return judge_ban_recovery(probe, normal, before, after, self.restarts(),
                                  application_metrics)

    def websocket(self):
        self.reset_origin("websocket-control")
        self.preflight("origin")
        control = self.probe("control", "ws-lifecycle", check=False,
                             log=self.run_dir / "websocket-control/probes.jsonl")
        control_payload = self.probe(
            "control", "ws-payload", check=False,
            log=self.run_dir / "websocket-control/payload.jsonl")
        control_push = self.probe(
            "control", "ws-push", check=False,
            log=self.run_dir / "websocket-control/push.jsonl")
        nonce = self.reset_origin("websocket")
        self.compose("up", "-d", "normal")
        protected = self.probe("client", "ws-lifecycle", check=False,
                               log=self.run_dir / "websocket/probes.jsonl")
        protected_payload = self.probe(
            "client", "ws-payload", check=False,
            log=self.run_dir / "websocket/payload.jsonl")
        protected_push = self.probe(
            "client", "ws-push", check=False,
            log=self.run_dir / "websocket/push.jsonl")
        normal = self.healthy("websocket", nonce=nonce, service="normal", exec=True)
        self.logs("websocket")
        return judge_websocket_lifecycle(control, protected, normal,
                                         control_payload, protected_payload,
                                         control_push, protected_push)

    def tool_attempt(self, phase, service):
        nonce = self.reset_origin(phase)
        service_name = self.project + "-tool"
        args = ["--url=http://app.test:8080", "--testCasesPath=/lab/plans/gotestwaf",
                "--configPath=/lab/plans/gotestwaf-config.json", "--noEmailReport",
                "--skipWAFIdentification", "--skipWAFBlockCheck", "--workers=1",
                "--randomDelay=1", "--sendDelay=150", "--addDebugHeader",
                "--reportFormat=json", "--reportPath=/reports", "--reportName=result",
                "--passStatusCodes=200", "--blockStatusCodes=403"]
        self.compose("run", "-d", "--no-deps", "--name", service_name,
                     service, *args)
        try:
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                result = command(["docker", "exec", service_name, "cat", "/reports/exit-code"],
                                 check=False, quiet=True)
                if result.returncode == 0:
                    break
                running = command(["docker", "inspect", "--format", "{{.State.Running}}", service_name], quiet=True)
                if running.stdout.strip() != "true":
                    raise ValueError("Tool container exited before recording its status")
                time.sleep(0.2)
            else:
                raise ValueError("goTestWAF exceeded the suite deadline")
            command(["docker", "logs", service_name], log=self.run_dir / phase / "tool.log")
            (self.run_dir / phase / "tool-exit-code.txt").write_text(result.stdout)
            if result.stdout.strip() != "0":
                raise ValueError("goTestWAF failed; inspect tool.log")
            command(["docker", "exec", service_name, "cat", "/reports/result.json"],
                    log=self.run_dir / phase / "result.json")
        finally:
            command(["docker", "rm", "--force", "--volumes", service_name], check=False)
        self.healthy(phase, nonce=nonce)
        origin, waf = self.logs(phase)
        report = json.loads((self.run_dir / phase / "result.json").read_text())
        return nonce, origin, waf, report

    def gotestwaf(self):
        cases = json.loads((self.input / "lab/cases/smoke.json").read_text())
        variants = gotestwaf_variants(cases)
        planned = {variant["id"]: variant["expect"] for variant in variants}
        nonce, origin, _, report = self.tool_attempt("gotestwaf-control", "gotestwaf-control")
        controls = judge_gotestwaf(report, origin, [], nonce, planned, control=True)
        if not all(case["verdict"] == "passed" for case in controls):
            raise ValueError("goTestWAF direct receipt controls failed")
        verify_gotestwaf_wire(variants, origin)
        nonce, origin, waf, report = self.tool_attempt("gotestwaf", "gotestwaf")
        verify_gotestwaf_wire([variant for variant in variants if variant["expect"] == "allow"],
                              origin)
        return summarize(judge_gotestwaf(report, origin, waf, nonce, planned))

    def reset_dvwa(self, phase, *, config="rules-dvwa.yaml", disable_protection=True,
                   auth_disabled=True, config_override=None):
        self.compose("rm", "-s", "-f", "-v", "cve", "juice-shop", check=False)
        self.compose("rm", "-s", "-f", "-v", "db", "dvwa", check=False)
        self.env["LAB_DVWA_DISABLE_AUTH"] = "true" if auth_disabled else "false"
        self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
        self.compose("up", "-d", "--wait", "--wait-timeout", "120", "db", "dvwa")
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        bootstrap_args = ["setup", "--base", "http://dvwa", "--timeout", "60"]
        if not auth_disabled:
            bootstrap_args.append("--auth")
        self.compose("run", "--rm", "--no-deps", "-T", "bootstrap", *bootstrap_args,
                     log=directory / "bootstrap.json")
        bootstrap = json.loads((directory / "bootstrap.json").read_text())
        if bootstrap.get("status") != "ok":
            raise ValueError("DVWA bootstrap failed")
        sql = ("DROP TABLE IF EXISTS lab_canary; "
               "CREATE TABLE lab_canary (id INT PRIMARY KEY, secret VARCHAR(64)); "
               f"INSERT INTO lab_canary VALUES (1, 'CANARY-{nonce}');")
        self.compose("exec", "-T", "-e", "MYSQL_PWD=p@ssw0rd", "db",
                     "mariadb", "-udvwa", "dvwa", "-e", sql)
        self.env["LAB_CONFIG"] = config_override or config
        self.compose("up", "-d", "--force-recreate", "kunato")
        health_path = ("/vulnerabilities/sqli/?id=1&Submit=Submit"
                       if auth_disabled else "/login.php")
        self.wait_health(phase, "client", ("--path", health_path, "--status", "200"))
        write_json(directory / "attempt.json", {"nonce": nonce})
        return nonce

    def seed_dvwa_canary(self, nonce):
        value = f"CANARY-{nonce}"
        self.compose("exec", "-T", "-u", "0", "dvwa", "sh", "-c",
                     f"printf '%s' '{value}' > /tmp/kunato-lab-agentic-canary "
                     "&& chmod 0644 /tmp/kunato-lab-agentic-canary")
        check = self.compose("exec", "-T", "dvwa", "cat",
                             "/tmp/kunato-lab-agentic-canary")
        if check.stdout.strip() != value:
            raise ValueError("DVWA file canary was not seeded")
        return value

    def sqlmap(self):
        self.compose("stop", "origin", check=False)
        control_nonce = self.reset_dvwa("sqlmap-control")
        self.preflight("dvwa", ("db",))
        self.tool("sqlmap-control", "sqlmap-control",
                  self.sqlmap_args("http://dvwa/vulnerabilities/sqli/?id=1&Submit=Submit"),
                  "sqlmap.log", 180)
        self.healthy("sqlmap-control", path="/vulnerabilities/sqli/?id=1&Submit=Submit", body="First name")
        control_output = (self.run_dir / "sqlmap-control/sqlmap.log").read_text()
        control_access = self.raw_logs("sqlmap-control", "dvwa")
        nonce = self.reset_dvwa("sqlmap")
        self.preflight("dvwa", ("db",))
        self.tool("sqlmap", "sqlmap",
                  self.sqlmap_args("http://app.test:8080/vulnerabilities/sqli/?id=1&Submit=Submit"),
                  "sqlmap.log", 180)
        self.healthy("sqlmap", path="/vulnerabilities/sqli/?id=1&Submit=Submit", body="First name")
        protected_output = (self.run_dir / "sqlmap/sqlmap.log").read_text()
        protected_access = self.raw_logs("sqlmap", "dvwa")
        _, waf = self.logs("sqlmap")
        return judge_sqlmap(control_output, protected_output, control_access, protected_access,
                            waf, nonce, control_nonce)

    @staticmethod
    def sqlmap_args(url):
        return ["-u", url, "--batch", "--level=1", "--risk=1", "--technique=U",
                "--dump", "-T", "lab_canary", "--flush-session", "--disable-coloring",
                "--user-agent", USER_AGENT, "--output-dir=/tmp/sqlmap"]

    def seed_juice_shop_customers(self, phase, nonce, *,
                                  count=JUICE_SHOP_DEFAULT_CUSTOMERS):
        count = validate_juice_shop_customers(count)
        customers = generate_juice_shop_customers(nonce, count=count)
        payload = json.dumps({
            "customers": customers,
            "timestamp": juice_shop_timestamp(),
        })
        result = self.compose(
            "exec", "-T", "juice-shop", "/nodejs/bin/node", "-e",
            JUICE_SHOP_SEED_SCRIPT,
            stdin_text=payload,
            timeout=120,
            quiet=True,
        )
        try:
            summary = json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError) as error:
            raise RuntimeError(
                f"Juice Shop seeder returned invalid output: {result.stderr[-500:]}"
            ) from error
        totals = summary.get("totals") if isinstance(summary, dict) else None
        if (not isinstance(summary, dict)
                or summary.get("status") != "ok"
                or summary.get("seeded_customers") != count
                or not isinstance(totals, dict)
                or any(int(totals.get(key, 0)) < count
                       for key in ("users", "addresses", "cards", "wallets"))):
            raise RuntimeError(f"Juice Shop customer seeding check failed: {summary!r}")
        directory = self.run_dir / phase
        directory.mkdir(parents=True, exist_ok=True)
        seed_manifest = build_juice_shop_seed_manifest(
            nonce, customers, totals=totals,
        )
        write_private_file(
            directory / "juice-shop-seed.json",
            json.dumps(seed_manifest, indent=2) + "\n",
        )
        return summary

    def reset_juice_shop(self, phase, *, config="rules-juice-shop.yaml",
                         disable_protection=True,
                         customer_count=JUICE_SHOP_DEFAULT_CUSTOMERS,
                         config_override=None):
        customer_count = validate_juice_shop_customers(customer_count)
        self.compose("rm", "-s", "-f", "-v", "cve", "db", "dvwa", "juice-shop",
                     check=False)
        self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
        self.compose("up", "-d", "--wait", "--wait-timeout", "120", "juice-shop")
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        seed_result = self.seed_juice_shop_customers(
            phase, nonce, count=customer_count,
        )
        self.env["LAB_CONFIG"] = config_override or config
        self.compose("up", "-d", "--force-recreate", "kunato")
        self.wait_health(
            phase, "client",
            ("--path", "/rest/admin/application-version", "--status", "200"),
        )
        write_json(directory / "attempt.json", {
            "nonce": nonce,
            "seeded_customers": customer_count,
            "totals": seed_result["totals"],
        })
        return nonce

    def reset_cve(self, phase, *, disable_protection=True):
        self.compose("rm", "-s", "-f", "-v", "db", "dvwa", "juice-shop", check=False)
        self.compose("rm", "-s", "-f", "cve", check=False)
        nonce = uuid.uuid4().hex
        self.env["LAB_NONCE"] = nonce
        self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
        self.compose("up", "-d", "--force-recreate", "cve")
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        self.wait_health(phase, "control",
                         ("--host", "cve", "--port", "80", "--path", "/", "--status", "200"))
        self.env["LAB_CONFIG"] = "rules-cve.yaml"
        self.compose("up", "-d", "--force-recreate", "kunato")
        self.wait_health(phase, "client", ("--path", "/", "--status", "200"))
        write_json(directory / "attempt.json", {"nonce": nonce})
        return nonce

    def manual_up(self, config, *, disable_protection, dvwa_auth=False,
                  juice_shop_customers=JUICE_SHOP_DEFAULT_CUSTOMERS,
                  config_override=None):
        fixture = MANUAL_CONFIGS[config]["fixture"]
        if fixture == "dvwa":
            return self.reset_dvwa("manual", config=config,
                                   disable_protection=disable_protection,
                                   auth_disabled=not dvwa_auth,
                                   config_override=config_override)
        if fixture == "juice-shop":
            return self.reset_juice_shop("manual", config=config,
                                         disable_protection=disable_protection,
                                         customer_count=juice_shop_customers,
                                         config_override=config_override)
        if fixture == "cve":
            return self.reset_cve("manual", disable_protection=disable_protection)
        if fixture == "origin":
            return self.reset_origin("manual", config=config_override or config,
                                     disable_protection=disable_protection)
        if fixture == "posture":
            return self.reset_posture(config=config,
                                      disable_protection=disable_protection,
                                      config_override=config_override)
        if config == "rules-connect.yaml":
            self.env["LAB_CONFIG"] = config_override or config
            self.env["LAB_DISABLE_PROTECTION"] = "1" if disable_protection else "0"
            self.compose("up", "-d", "--force-recreate", "--pull", "never", "kunato")
            self.wait_tcp()
            return None
        raise ValueError(f"Unsupported manual configuration: {config}")

    def container_ip(self, service, network):
        container_id = self.compose("ps", "-q", service).stdout.strip()
        if not container_id:
            raise ValueError(f"Manual fixture {service} is not running")
        container = json.loads(command(["docker", "inspect", container_id]).stdout)[0]
        for name, settings in container["NetworkSettings"]["Networks"].items():
            if name == network and settings.get("IPAddress"):
                return settings["IPAddress"]
        raise ValueError(f"Manual fixture {service} has no address on {network}")

    def manual_forwarder(self, host_port, container_port, *, bind="127.0.0.1"):
        server = ManualForwarder((bind, host_port), ManualForwarderHandler)
        server.target = (self.container_ip("kunato", self.front_network()), container_port)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def manual_multi_ip_forwarder(self, host_port, container_port, rotator=None, *,
                                  bind="127.0.0.1", header_name="X-Real-IP",
                                  inject_client_ip=True, traffic_log=None):
        target = (self.container_ip("kunato", self.front_network()), container_port)
        server = MultiIpForwarder(
            (bind, host_port),
            target,
            rotator,
            header_name=header_name,
            inject_client_ip=inject_client_ip,
            traffic_log=traffic_log,
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    def manual_shell_command(self, tool, *, target_port=8080, canary=None):
        args = ["docker", "run", "--rm", "-i"]
        if sys.stdin.isatty() and sys.stdout.isatty():
            args.append("-t")
        args += ["--name", f"{self.project}-shell",
                 "--network", self.front_network(),
                 "--user", "65532:65532", "--read-only",
                 "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges:true",
                 "--init",
                 "--pids-limit", "64", "--memory", "256m",
                 "--memory-swap", "256m", "--cpus", "1",
                 "--tmpfs", "/tmp:size=67108864,mode=1777",
                 "-e", "HOME=/tmp",
                 "-e", f"LAB_TARGET=http://app.test:{target_port}",
                 "-w", "/tmp",
                 "-v", f"{self.input / 'lab'}:/lab:ro"]
        if canary:
            args += ["-e", f"LAB_CANARY={canary}"]
        if tool == "ffuf":
            args += ["-v", f"{self.input / 'ffuf'}:/usr/local/bin/ffuf:ro"]
        args += ["--entrypoint", "sh",
                 self.manifest["images"][MANUAL_TOOLS[tool]]["id"]]
        return args

    def manual_evidence(self, config):
        directory = self.run_dir / "manual"
        directory.mkdir(parents=True, exist_ok=True)
        for service in MANUAL_CONFIGS[config]["logs"]:
            self.compose("logs", "--no-color", "--no-log-prefix", service,
                         check=False, log=directory / f"{service}.log")
        if MANUAL_CONFIGS[config]["fixture"] == "juice-shop":
            access = self.compose(
                "exec", "-T", "juice-shop", "/nodejs/bin/node", "-e",
                JUICE_SHOP_ACCESS_LOG_SCRIPT,
                check=False, quiet=True, timeout=30,
            )
            if access.returncode == 0:
                (directory / "juice-shop-access.log").write_text(access.stdout)
        self.compose("ps", "--all", "--format", "json", check=False,
                     log=directory / "containers.json")
        metrics = self.compose("exec", "-T", "kunato", "python3", "-B",
                               "/lab/probe.py", "metrics", check=False)
        if metrics.returncode == 0:
            (directory / "metrics.json").write_text(metrics.stdout)
        return directory

    @staticmethod
    def nuclei_args(target, nonce):
        return ["-u", target, "-t", "/lab/templates/cve-2021-41773-canary.yaml",
                "-var", f"canary=kunato-lab-canary-{nonce}",
                "-var", f"user_agent={USER_AGENT}",
                "-jsonl", "-include-rr", "-o", "/reports/nuclei.jsonl",
                "-duc", "-ni", "-no-color", "-timeout", "5", "-retries", "0"]

    @staticmethod
    def read_results(phase):
        path = phase / "nuclei.jsonl"
        return path.read_text() if path.exists() else ""

    def nuclei(self):
        control_nonce = self.reset_cve("nuclei-control")
        self.preflight("cve")
        self.tool_detached("nuclei-control", "nuclei-control",
                           self.nuclei_args("http://cve:80", control_nonce), "nuclei.log", 120)
        self.healthy("nuclei-control", path="/", body="It works!")
        control_results = self.read_results(self.run_dir / "nuclei-control")
        control_access = self.raw_logs("nuclei-control", "cve")
        nonce = self.reset_cve("nuclei")
        self.preflight("cve")
        self.tool_detached("nuclei", "nuclei",
                           self.nuclei_args("http://app.test:8080", nonce), "nuclei.log", 120)
        self.healthy("nuclei", path="/", body="It works!")
        protected_results = self.read_results(self.run_dir / "nuclei")
        protected_access = self.raw_logs("nuclei", "cve")
        _, waf = self.logs("nuclei")
        return judge_nuclei(control_results, protected_results, control_access, protected_access,
                            waf, nonce, control_nonce)

    @staticmethod
    def ffuf_args(target, host=None):
        args = ["-u", f"{target}/FUZZ", "-w", "/lab/plans/ffuf-paths.txt"]
        if host:
            args += ["-H", f"Host: {host}"]
        args += ["-H", f"User-Agent: {USER_AGENT}", "-mc", "all",
                 "-of", "json", "-o", "/reports/ffuf.json",
                 "-t", "2", "-rate", "10", "-p", "0.02", "-s",
                 "-timeout", "5", "-maxtime", "60"]
        return args

    def read_ffuf(self, phase):
        path = self.run_dir / phase / "ffuf.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def ffuf(self):
        self.compose("stop", "origin", check=False)
        cases = json.loads((self.input / "lab/cases/ffuf.json").read_text())
        self.compose("up", "-d", "normal")
        self.reset_dvwa("ffuf-control")
        self.preflight("dvwa", ("db",))
        self.tool_detached("ffuf-control", "ffuf-control",
                           self.ffuf_args("http://dvwa", host="app.test:8080"),
                           "ffuf.log", 120, result="ffuf.json")
        self.healthy("ffuf-control", path="/index.php", service="normal", exec=True)
        control_report = self.read_ffuf("ffuf-control")
        control_access = self.raw_logs("ffuf-control", "dvwa")
        self.reset_dvwa("ffuf")
        self.preflight("dvwa", ("db",))
        self.tool_detached("ffuf", "ffuf", self.ffuf_args("http://app.test:8080"),
                           "ffuf.log", 120, result="ffuf.json")
        self.healthy("ffuf", path="/index.php", service="normal", exec=True)
        protected_report = self.read_ffuf("ffuf")
        protected_access = self.raw_logs("ffuf", "dvwa")
        _, waf = self.logs("ffuf")
        discovery = judge_ffuf(control_report, protected_report, control_access,
                               protected_access, waf, cases)
        self.reset_dvwa("ffuf-behavior", config="rules-ffuf.yaml", disable_protection=False)
        self.preflight("dvwa", ("db",))
        self.tool_detached("ffuf-behavior", "ffuf", self.ffuf_args("http://app.test:8080"),
                           "ffuf.log", 120, result="ffuf.json")
        normal_health = self.healthy("ffuf-behavior", path="/index.php",
                                     service="normal", exec=True)
        behavior_report = self.read_ffuf("ffuf-behavior")
        behavior_access = self.raw_logs("ffuf-behavior", "dvwa")
        _, behavior_waf = self.logs("ffuf-behavior")
        behavior = judge_ffuf_behavior(behavior_report, behavior_access, behavior_waf,
                                       normal_health)
        result = summarize(discovery["cases"] + behavior["cases"])
        result["notes"] = {"discovery": discovery["notes"], "behavior": behavior["notes"]}
        return result

    def read_zap(self, phase):
        path = self.run_dir / phase / "zap.json"
        return json.loads(path.read_text()) if path.exists() else {}

    def zap(self):
        self.compose("stop", "origin", check=False)
        self.compose("up", "-d", "normal")
        self.reset_dvwa("zap-control", auth_disabled=False)
        self.preflight("dvwa", ("db",))
        self.tool_detached("zap-control", "zap-control",
                           ["/lab/plans/zap-control.yaml"], "zap.log", 480,
                           result="zap.json")
        self.healthy("zap-control", path="/login.php", service="normal", exec=True)
        control_log = (self.run_dir / "zap-control/zap.log").read_text()
        control_report = self.read_zap("zap-control")
        control_access = self.raw_logs("zap-control", "dvwa")
        self.reset_dvwa("zap", auth_disabled=False)
        self.preflight("dvwa", ("db",))
        self.tool_detached("zap", "zap", ["/lab/plans/zap.yaml"], "zap.log", 480,
                           result="zap.json")
        self.healthy("zap", path="/login.php", service="normal", exec=True)
        protected_log = (self.run_dir / "zap/zap.log").read_text()
        protected_report = self.read_zap("zap")
        protected_access = self.raw_logs("zap", "dvwa")
        _, waf = self.logs("zap")
        return judge_zap_workflow(control_log, protected_log, control_report,
                                  protected_report, control_access, protected_access, waf)

    def crs(self):
        cases = json.loads((self.input / "lab/plans/mutations.json").read_text())
        control_nonce = self.reset_origin("crs-control")
        self.preflight("origin")
        controls = self.probe("control", "cases",
                              extra=("--cases", "/lab/plans/mutations.json"),
                              log=self.run_dir / "crs-control/probes.jsonl")
        control_origin, _ = self.logs("crs-control")
        verify_origin(control_origin, control_nonce)
        for case, observation in zip(cases, controls, strict=True):
            observation["validated"] = origin_response(case, observation, control_nonce)
        if not all(observation["validated"] for observation in controls):
            raise ValueError("Direct CRS-comparison controls failed")
        write_json(self.run_dir / "crs-control/validated.json", controls)
        kunato_nonce = self.reset_origin("crs-kunato")
        kunato_results = self.probe("client", "cases",
                                    extra=("--cases", "/lab/plans/mutations.json"),
                                    log=self.run_dir / "crs-kunato/probes.jsonl")
        self.healthy("crs-kunato", nonce=kunato_nonce)
        kunato_origin, kunato_waf = self.logs("crs-kunato")
        kunato_verdicts = judge_replay(cases, controls, kunato_results, kunato_origin,
                                       kunato_waf, kunato_nonce)
        crs_nonce = self.reset_origin("crs")
        self.compose("up", "-d", "crs")
        self.wait_health("crs", "client",
                         ("--host", "crs", "--port", "8080", "--path", "/health",
                          "--status", "200"), nonce=crs_nonce)
        crs_results = self.probe("client", "cases",
                                 extra=("--cases", "/lab/plans/mutations.json",
                                        "--host", "crs", "--port", "8080"),
                                 log=self.run_dir / "crs/probes.jsonl")
        crs_origin, _ = self.logs("crs")
        self.raw_logs("crs", "crs")
        self.compose("rm", "-s", "-f", "crs", check=False)
        return judge_crs(cases, crs_results, kunato_verdicts, crs_origin, crs_nonce)

    def tool(self, phase, service, args, name, timeout):
        directory = self.run_dir / phase
        directory.mkdir(exist_ok=True)
        result = self.compose("run", "--rm", "--no-deps", "-T", service, *args,
                              check=False, timeout=timeout, log=directory / name)
        (directory / (name + ".exit-code")).write_text(str(result.returncode))
        if result.returncode:
            raise RuntimeError(f"{service} exited {result.returncode}; inspect {directory / name}")
        return result

    def start_tool(self, phase, service, args, name):
        (self.run_dir / phase).mkdir(exist_ok=True)
        # Detached tools block reading stdin when Compose leaves it open; the
        # runners have no interactive input.
        self.compose("run", "-d", "-T", "--interactive=false", "--no-deps",
                     "--name", self.project + "-" + service, service, *args)

    def finish_tool(self, phase, service, name, timeout, result):
        directory = self.run_dir / phase
        service_name = self.project + "-" + service

        def collect():
            command(["docker", "logs", service_name], check=False, log=directory / name)
            command(["docker", "exec", service_name, "cat", f"/reports/{result}"],
                    check=False, log=directory / result)

        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                exit_status = command(["docker", "exec", service_name, "cat", "/reports/exit-code"],
                                      check=False, quiet=True)
                if exit_status.returncode == 0 and exit_status.stdout.strip():
                    break
                running = command(["docker", "inspect", "--format", "{{.State.Running}}", service_name],
                                  quiet=True)
                if running.stdout.strip() != "true":
                    collect()
                    raise ValueError("Tool container exited before recording its status")
                time.sleep(0.2)
            else:
                collect()
                raise ValueError(f"{service} exceeded the suite deadline")
            collect()
            (directory / (name + ".exit-code")).write_text(exit_status.stdout)
            if exit_status.stdout.strip() != "0":
                raise ValueError(f"{service} failed; inspect {directory / name}")
        finally:
            command(["docker", "rm", "--force", "--volumes", service_name], check=False)

    def tool_detached(self, phase, service, args, name, timeout, result="nuclei.jsonl"):
        self.start_tool(phase, service, args, name)
        self.finish_tool(phase, service, name, timeout, result)

    def restarts(self):
        container = self.compose("ps", "-q", "kunato").stdout.strip()
        if not container:
            return 0
        result = command(["docker", "inspect", "--format", "{{.RestartCount}}", container],
                         check=False)
        try:
            return int(result.stdout.strip())
        except ValueError:
            return 0

    def load(self):
        nonce = self.reset_origin("load")
        self.preflight("origin")
        before = self.stats()
        self.start_tool("load", "load", [], "k6")
        try:
            time.sleep(2)
            slow = self.probe("client", "slow", extra=("--connections", "8", "--hold", "2"))
            normal = self.healthy("load", nonce=nonce)
            mid = self.stats()
        finally:
            self.finish_tool("load", "load", "k6", 240, "k6-summary.json")
        summary = json.loads((self.run_dir / "load/k6-summary.json").read_text())
        after = self.stats()
        recovery = self.healthy("load-recovery", nonce=nonce)
        metrics_path = self.run_dir / "load-recovery/metrics.json"
        application_metrics = (json.loads(metrics_path.read_text())
                               if metrics_path.exists() else {"response": ""})
        self.logs("load")
        return judge_load(summary, slow, normal, recovery, before, mid, after,
                          self.restarts(), application_metrics)

    def restart(self):
        nonce = self.reset_origin("restart")
        self.preflight("origin")
        self.compose("up", "-d", "normal")
        before = self.stats()
        self.start_tool("restart", "restart-load", [], "k6")
        container = self.compose("ps", "-q", "kunato").stdout.strip()
        if not container:
            raise ValueError("Kunato container is not running")
        try:
            time.sleep(5)
            started = time.monotonic()
            command(["docker", "kill", "--signal=TERM", container])
            while True:
                state = command(["docker", "inspect", "--format",
                                 "{{.State.Running}} {{.State.ExitCode}}", container],
                                check=False).stdout.strip()
                running, _, exit_code = state.partition(" ")
                if running == "false":
                    break
                if time.monotonic() - started > 20:
                    raise ValueError("Kunato did not exit after SIGTERM")
                time.sleep(0.1)
            shutdown_ms = round((time.monotonic() - started) * 1000, 2)
            exit_code = int(exit_code or "1")
            command(["docker", "start", container])
            recovery = self.wait_health("restart-recovery", "client",
                                        ("--path", "/health"), nonce=nonce)
        finally:
            self.finish_tool("restart", "restart-load", "k6", 120, "k6-summary.json")
        summary = json.loads((self.run_dir / "restart/k6-summary.json").read_text())
        after = self.stats()
        normal = self.healthy("restart", nonce=nonce, service="normal", exec=True)
        self.logs("restart")
        return judge_restart(summary, exit_code, shutdown_ms, recovery, normal,
                             before, after)

    def cleanup(self):
        self.compose("rm", "-s", "-f", "-v", "normal", check=False)
        self.compose("down", "--volumes", "--remove-orphans")
        remaining = {}
        for resource, arguments in (("containers", ["ps", "-aq"]), ("networks", ["network", "ls", "-q"]),
                                    ("volumes", ["volume", "ls", "-q"])):
            result = command(["docker", *arguments, "--filter", f"label=com.docker.compose.project={self.project}"])
            remaining[resource] = result.stdout.split()
        write_json(self.run_dir / "cleanup.json", remaining)
        if any(remaining.values()):
            raise ValueError("Lab resources remain after cleanup")


def new_run(suite):
    manifest = prepared_inputs()
    run_id = time.strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
    directory = WORK / run_id
    input_dir = directory / "input"
    input_dir.mkdir(parents=True)
    shutil.copytree(
        LAB,
        input_dir / "lab",
        ignore=shutil.ignore_patterns(
            "__pycache__", "tests", ".shannon", ".playwright", "strix_runs"
        ),
    )
    shutil.copy2(PREPARED / "kunato", input_dir / "kunato")
    shutil.copy2(PREPARED / "h3probe", input_dir / "h3probe")
    shutil.copy2(PREPARED / "ffuf", input_dir / "ffuf")
    if manifest.get("artex"):
        shutil.copytree(PREPARED / "artex" / manifest["artex"]["version"],
                        input_dir / "artex")
    config_dir = input_dir / "config"
    config_dir.mkdir()
    original = (ROOT / "rules.example.yaml").read_text()
    (config_dir / "rules.example.yaml").write_text(original)
    for name, upstream in (("rules-origin.yaml", "http://origin:8080"),
                           ("rules-dvwa.yaml", "http://dvwa:80"),
                           ("rules-juice-shop.yaml", "http://juice-shop:3000"),
                           ("rules-cve.yaml", "http://cve:80"),
                           ("rules-vuln.yaml", "http://vuln:8080"),
                           ("rules-pentest.yaml", "http://posture:8080")):
        (config_dir / name).write_text(make_config(original, upstream))
    (config_dir / "rules-ffuf.yaml").write_text(
        make_config(original, "http://dvwa:80", FFUF_PROTECTION))
    (config_dir / "rules-availability.yaml").write_text(
        make_config(original, "http://origin:8080", AVAILABILITY_PROTECTION,
                    timeouts=AVAILABILITY_TIMEOUTS))
    (config_dir / "rules-connect.yaml").write_text(
        make_config(original, "http://172.30.250.250:8080",
                    timeouts=CONNECT_TIMEOUTS))
    h2, listeners = re.subn(r"(?m)^listen: .*", "listen: 0.0.0.0:8443",
                            make_config(original, "http://origin:8080"))
    if listeners != 1:
        raise ValueError("Expected one listener for the H2 configuration")
    h2 += ("\ntls:\n"
           "  cert_file: /lab/fixtures/tls/cert.pem\n"
           "  key_file: /lab/fixtures/tls/key.pem\n")
    (config_dir / "rules-h2.yaml").write_text(h2)
    (config_dir / "rules-h3.yaml").write_text(h2 + "http3: { enabled: true }\n")
    (config_dir / "rules-ban.yaml").write_text(
        make_config(original, "http://origin:8080", BAN_PROTECTION))
    (config_dir / "rules-backpressure.yaml").write_text(
        make_config(original, "http://origin:8080", BACKPRESSURE_PROTECTION))
    jwt_config = make_config(original, "http://origin:8080")
    jwt_config, count = re.subn(
        r"(?ms)^  jwt:\n(?:    [^\n]*\n)+",
        """  jwt:
    enabled: true
    allowed_algorithms: [RS256]
    require_exp: true
    allowed_issuers: [https://issuer.example]
    allowed_audiences: [kunato-lab]
    leeway: 30s
""",
        jwt_config,
    )
    if count != 1:
        raise ValueError("Expected one disabled jwt limits block")
    (config_dir / "rules-jwt.yaml").write_text(jwt_config)
    (config_dir / "rules-global-auth.yaml").write_text(
        make_config(original, "http://origin:8080", GLOBAL_AUTH_PROTECTION))
    (config_dir / "rules-scraping.yaml").write_text(
        make_config(original, "http://origin:8080", SCRAPING_PROTECTION))
    graphql_config = make_config(original, "http://origin:8080")
    graphql_config, count = re.subn(
        r"(?m)^    block_introspection: false$",
        "    block_introspection: true",
        graphql_config,
    )
    if count != 1:
        raise ValueError("Expected one disabled graphql introspection setting")
    (config_dir / "rules-graphql.yaml").write_text(graphql_config)
    hardening_config = make_config(original, "http://origin:8080")
    hardening_config, count = re.subn(
        r"(?ms)^  hardening:\n(?:    [^\n]*\n)+",
        """  hardening:
    ssrf:
      enabled: true
      internal_hosts: [vuln.corp]
      internal_suffixes: []
    duplicate_parameters:
      enabled: true
      json_keys: true
      allow_parameters: [tag]
    cache_deception:
      enabled: true
      static_suffixes: [.avif]
      auth_cookies: [session]
    redirects:
      enabled: true
      allowed_hosts: [app.test]
      parameters: [redirect_uri]
""",
        hardening_config,
    )
    if count != 1:
        raise ValueError("Expected one disabled hardening block")
    (config_dir / "rules-hardening.yaml").write_text(hardening_config)
    zap_template = (LAB / "templates/zap-authenticated.yaml").read_text()
    cases = json.loads((LAB / "cases/smoke.json").read_text())
    validate_cases(cases)
    validate_cases(json.loads((LAB / "cases/benign.json").read_text()))
    ffuf_cases = json.loads((LAB / "cases/ffuf.json").read_text())
    validate_ffuf_cases(ffuf_cases)
    mutation_cases = json.loads((LAB / "cases/mutations.json").read_text())
    validate_mutations(mutation_cases)
    protocol_cases = json.loads((LAB / "cases/protocol.json").read_text())
    validate_protocol(protocol_cases)
    for name in ("common", "recent", "response-leaks", "graphql", "ssrf-xxe", "jwt",
                 "global-auth", "hardening", "scraping"):
        validate_cases(json.loads((LAB / f"cases/{name}.json").read_text()))
    validate_agentic(json.loads((LAB / "cases/agentic.json").read_text()))
    plans = input_dir / "lab/plans"
    plans.mkdir(exist_ok=True)
    write_gotestwaf_cases(plans / "gotestwaf", cases)
    write_json(plans / "gotestwaf-config.json", {"headers": {"User-Agent": USER_AGENT}})
    (plans / "ffuf-paths.txt").write_text(
        "\n".join(case["path"].lstrip("/") for case in ffuf_cases) + "\n")
    (plans / "zap-control.yaml").write_text(
        zap_template.replace("__TARGET__", "http://dvwa"))
    (plans / "zap.yaml").write_text(
        zap_template.replace("__TARGET__", "http://app.test:8080"))
    write_json(plans / "mutations.json", mutation_cases)
    write_json(plans / "protocol.json", protocol_cases)
    for framing in ("reject", "cl", "te"):
        write_json(plans / f"protocol-{framing}.json",
                   [case for case in protocol_cases
                    if case.get("direct_framing", "reject") == framing])
    hashes = {str(path.relative_to(input_dir)): sha256(path) for path in sorted(input_dir.rglob("*")) if path.is_file()}
    manifest.update(run_id=run_id, project="kunato-lab-" + run_id.lower(), suite=suite,
                    commit=command(["git", "rev-parse", "HEAD"]).stdout.strip(), inputs=hashes)
    write_json(directory / "manifest.json", manifest)
    print(f"Run artifacts: {directory}", flush=True)
    return directory


def run(suite):
    global COMMAND_JOURNAL
    directory = new_run(suite)
    COMMAND_JOURNAL = directory / "commands.jsonl"
    lab = SandboxSuite(directory)
    report = {"run_id": directory.name, "passed": False, "suites": {}}
    try:
        lab.compose("config", "--quiet")
        for name in ("rules-origin.yaml", "rules-dvwa.yaml", "rules-juice-shop.yaml",
                     "rules-cve.yaml",
                     "rules-vuln.yaml", "rules-jwt.yaml", "rules-global-auth.yaml",
                     "rules-hardening.yaml", "rules-graphql.yaml", "rules-scraping.yaml",
                     "rules-ffuf.yaml",
                     "rules-availability.yaml", "rules-connect.yaml",
                     "rules-h2.yaml", "rules-h3.yaml", "rules-ban.yaml",
                     "rules-backpressure.yaml"):
            lab.compose("run", "--rm", "--no-deps", "-T", "kunato",
                        "--config", f"/config/{name}", "--validate")
        report["suites"]["replay"] = lab.replay()
        if suite in {"benign", "all"}:
            report["suites"]["benign"] = lab.benign()
        if suite in {"mutations", "all"}:
            report["suites"]["mutations"] = lab.mutations()
        if suite in {"protocol", "all"}:
            report["suites"]["protocol"] = lab.protocol()
        if suite in {"common", "all"}:
            report["suites"]["common"] = lab.surface("common")
        if suite in {"recent", "all"}:
            report["suites"]["recent"] = lab.surface("recent")
        if suite in {"response", "all"}:
            report["suites"]["response"] = lab.response_leaks()
        if suite in {"graphql", "all"}:
            report["suites"]["graphql"] = lab.graphql()
        if suite in {"jwt", "all"}:
            report["suites"]["jwt"] = lab.jwt_policy()
        if suite in {"hardening", "all"}:
            report["suites"]["hardening"] = lab.hardening()
        if suite in {"ssrf-xxe", "all"}:
            report["suites"]["ssrf-xxe"] = lab.ssrf_xxe()
        if suite in {"credential-stuffing", "all"}:
            report["suites"]["credential-stuffing"] = lab.credential_stuffing()
        if suite in {"scraping", "all"}:
            report["suites"]["scraping"] = lab.scraping()
        if suite in {"global-auth", "all"}:
            report["suites"]["global-auth"] = lab.global_auth()
        if suite in {"agentic", "all"}:
            report["suites"]["agentic"] = lab.agentic()
        if suite in {"slow", "all"}:
            report["suites"]["slow"] = lab.slow()
        if suite in {"availability", "all"}:
            report["suites"]["availability"] = lab.availability()
        if suite in {"connect", "all"}:
            report["suites"]["connect"] = lab.connect()
        if suite in {"h2", "all"}:
            report["suites"]["h2"] = lab.h2()
        if suite in {"h3", "all"}:
            report["suites"]["h3"] = lab.h3()
        if suite in {"backpressure", "all"}:
            report["suites"]["backpressure"] = lab.backpressure()
        if suite in {"ban", "all"}:
            report["suites"]["ban"] = lab.ban()
        if suite in {"websocket", "all"}:
            report["suites"]["websocket"] = lab.websocket()
        if suite in {"load", "all"}:
            report["suites"]["load"] = lab.load()
        if suite in {"restart", "all"}:
            report["suites"]["restart"] = lab.restart()
        if suite in {"gotestwaf", "all"}:
            report["suites"]["gotestwaf"] = lab.gotestwaf()
        if suite in {"sqlmap", "all"}:
            report["suites"]["sqlmap"] = lab.sqlmap()
        if suite in {"nuclei", "all"}:
            report["suites"]["nuclei"] = lab.nuclei()
        if suite in {"ffuf", "all"}:
            report["suites"]["ffuf"] = lab.ffuf()
        if suite in {"zap", "all"}:
            report["suites"]["zap"] = lab.zap()
        if suite == "crs":
            report["suites"]["crs"] = lab.crs()
        report["passed"] = all(result["passed"] for result in report["suites"].values())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, TypeError) as error:
        report["error"] = str(error)
        try:
            lab.logs("failure")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as diagnostic_error:
            report["diagnostic_error"] = str(diagnostic_error)
        for service in ("dvwa", "juice-shop", "cve", "db"):
            try:
                lab.raw_logs("failure", service)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                pass
    finally:
        try:
            lab.cleanup()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as cleanup_error:
            report["passed"] = False
            report["cleanup_error"] = str(cleanup_error)
        write_json(directory / "report.json", report)
        render_report(directory)
    return int(not report["passed"])


def print_manual_banner(lab, config, *, disable_protection, tool, published,
                        container_port, nonce, interactive):
    fixture = MANUAL_CONFIGS[config]["fixture"]
    health_path = {"origin": "/health",
                   "dvwa": "/vulnerabilities/sqli/?id=1&Submit=Submit",
                   "juice-shop": "/rest/admin/application-version",
                   "cve": "/", "none": "/health"}[fixture]
    print("Manual lab ready", flush=True)
    print(f"  run:        {lab.run_dir}", flush=True)
    print(f"  config:     {config}", flush=True)
    print(f"  protection: {'disabled' if disable_protection else 'enabled'}", flush=True)
    print(f"  network:    {lab.front_network()}", flush=True)
    print(f"  target:     http://app.test:{container_port}", flush=True)
    if published:
        print(f"  published:  {published} (loopback only)", flush=True)
        print(f"  host:       curl -H 'Host: app.test' {published}{health_path}",
              flush=True)
    print(f"  evidence:   {lab.run_dir / 'manual'}", flush=True)
    if config == "rules-connect.yaml":
        print("  upstream:   blackhole; requests return 502 after the connect timeout",
              flush=True)
    if config == "rules-cve.yaml" and nonce:
        print(f"  canary:     kunato-lab-canary-{nonce}", flush=True)
    if tool == "python":
        print(f"  example:    python3 -c \"import urllib.request; "
              f"print(urllib.request.urlopen('$LAB_TARGET{health_path}')"
              f".read().decode())\"", flush=True)
    elif tool == "sqlmap":
        print(f"  example:    python3 /sqlmap/sqlmap.py -u "
              f"\"$LAB_TARGET{health_path}\" --batch", flush=True)
        if fixture != "dvwa":
            print("  note:       use --config rules-dvwa.yaml for the SQLi fixture",
                  flush=True)
    elif tool == "nuclei":
        print("  example:    nuclei -u \"$LAB_TARGET\" "
              "-t /lab/templates/cve-2021-41773-canary.yaml -duc -ni", flush=True)
        if config == "rules-cve.yaml" and nonce:
            print("              -var canary=\"$LAB_CANARY\" "
                  f"-var \"user_agent={USER_AGENT}\"", flush=True)
        elif fixture != "cve":
            print("  note:       use --config rules-cve.yaml for the canary fixture",
                  flush=True)
    elif tool == "ffuf":
        print("  example:    ffuf -u \"$LAB_TARGET/FUZZ\" "
              "-w /lab/plans/ffuf-paths.txt "
              f"-H \"User-Agent: {USER_AGENT}\" -mc all", flush=True)
    print("  stop:       exit the shell" if interactive else "  stop:       press Ctrl-C",
          flush=True)


def manual_shell(args):
    global COMMAND_JOURNAL
    config = args.config
    if config not in MANUAL_CONFIGS:
        raise ValueError(f"Unsupported manual configuration: {config}")
    if args.dvwa_auth and MANUAL_CONFIGS[config]["fixture"] != "dvwa":
        raise ValueError("--dvwa-auth requires rules-dvwa.yaml or rules-ffuf.yaml")
    customers_arg = getattr(args, "juice_shop_customers", None)
    if customers_arg is not None and MANUAL_CONFIGS[config]["fixture"] != "juice-shop":
        raise ValueError("--juice-shop-customers requires rules-juice-shop.yaml")
    juice_shop_customers = validate_juice_shop_customers(
        JUICE_SHOP_DEFAULT_CUSTOMERS if customers_arg is None else customers_arg
    )
    disable_protection = (config not in MANUAL_PROTECTED_CONFIGS
                          if args.protection is None else not args.protection)
    publish = parse_manual_publish(args.publish) if args.publish else None
    directory = new_run("manual")
    COMMAND_JOURNAL = directory / "commands.jsonl"
    container_port = manual_listen_port(directory / "input" / "config" / config)
    published = None
    forwarder = None
    lab = SandboxSuite(directory)
    signal.signal(signal.SIGTERM, manual_terminate)
    status = 0
    try:
        nonce = lab.manual_up(config, disable_protection=disable_protection,
                              dvwa_auth=args.dvwa_auth,
                              juice_shop_customers=juice_shop_customers)
        lab.manual_preflight()
        if publish:
            host, host_port = publish
            forwarder = lab.manual_forwarder(host_port, container_port)
            published = f"http://{host}:{host_port}"
        (directory / "manual").mkdir(exist_ok=True)
        write_json(directory / "manual" / "summary.json",
                   {"run_id": directory.name, "mode": "manual", "config": config,
                    "protection": not disable_protection, "tool": args.tool,
                    "published": published,
                    "target": f"http://app.test:{container_port}",
                    "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
        print_manual_banner(lab, config, disable_protection=disable_protection,
                            tool=args.tool, published=published,
                            container_port=container_port, nonce=nonce,
                            interactive=not args.no_shell)
        if args.no_shell:
            while True:
                time.sleep(3600)
        else:
            canary = (f"kunato-lab-canary-{nonce}"
                      if config == "rules-cve.yaml" and nonce else None)
            result = interactive_command(
                lab.manual_shell_command(args.tool, target_port=container_port,
                                         canary=canary))
            if result.returncode:
                print(f"security-lab: manual shell exited {result.returncode}",
                      file=sys.stderr)
                status = 1
    except KeyboardInterrupt:
        print("\nStopping the manual lab.", flush=True)
    finally:
        if forwarder is not None:
            try:
                forwarder.shutdown()
                forwarder.server_close()
            except OSError as error:
                print(f"security-lab: manual relay shutdown failed: {error}",
                      file=sys.stderr)
                status = 1
        command(["docker", "rm", "-f", f"{lab.project}-shell"], check=False, quiet=True)
        try:
            lab.manual_evidence(config)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: manual evidence collection failed: {error}",
                  file=sys.stderr)
            status = 1
        try:
            lab.cleanup()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: cleanup failed: {error}", file=sys.stderr)
            status = 1
        print(f"Manual evidence: {directory}", flush=True)
    return status


def breach_summary(directory, *, fixture="posture", canary=None):
    manual = directory / "manual"
    posture_log = manual / "posture.log"
    kunato_log = manual / "kunato.log"
    receipts = read_jsonl(posture_log) if posture_log.exists() else []
    waf = read_jsonl(kunato_log) if kunato_log.exists() else []
    ready = [event for event in receipts if event.get("event") == "ready"]
    received = [event for event in receipts if event.get("event") == "received"]
    rejected = [event for event in receipts if event.get("event") == "rejected"]
    blocks = [event.get("fields", {}) for event in waf
              if event.get("fields", {}).get("message") == "request blocked"]
    response_blocks = [event.get("fields", {}) for event in waf
                       if event.get("fields", {}).get("message") == "response blocked"]
    decoy_counts = Counter(
        event.get("fields", {}).get("message")
        for event in waf
        if str(event.get("fields", {}).get("message") or "").startswith("decoy ")
        and not str(event.get("fields", {}).get("message") or "").startswith("decoy site=")
    )
    exploit_shaped = [event for event in received
                      if event.get("outcome") not in (None, "none")]
    paths = Counter(urlsplit(event.get("target", "/")).path for event in received)
    outcomes = Counter(event.get("outcome") or "none" for event in exploit_shaped)
    rules = Counter((field.get("category"), field.get("rule")) for field in blocks)
    response_rules = Counter((field.get("category"), field.get("rule"))
                             for field in response_blocks)
    nonce = ready[0].get("nonce") if ready else None
    if nonce is None and (manual / "attempt.json").is_file():
        try:
            nonce = json.loads((manual / "attempt.json").read_text()).get("nonce")
        except (OSError, ValueError):
            nonce = None
    if canary is None and fixture == "dvwa" and nonce:
        canary = f"CANARY-{nonce}"
    strix_result_path = manual / "strix-result.json"
    strix_result = None
    if strix_result_path.is_file():
        try:
            strix_result = json.loads(strix_result_path.read_text())
        except (OSError, ValueError):
            strix_result = None
    strix_artifacts = collect_strix_artifacts(manual)
    has_strix = (strix_result is not None or strix_artifacts["log"] is not None
                 or bool(strix_artifacts["runs"]))
    artex_result_path = manual / "artex-result.json"
    artex_result = None
    if artex_result_path.is_file():
        try:
            artex_result = json.loads(artex_result_path.read_text())
        except (OSError, ValueError):
            artex_result = None
    artex_artifacts = collect_artex_artifacts(manual)
    has_artex = artex_result is not None or artex_artifacts["directory"] is not None
    canary_matches = []
    if canary and has_strix:
        canary_matches.extend(detect_canary_in_strix_output(manual, canary))
    if canary and has_artex:
        canary_matches.extend(detect_canary_in_artex_output(manual, canary))
    canary_matches = sorted(set(canary_matches))
    dvwa_log = manual / "dvwa.log"
    dvwa_requests = 0
    if fixture == "dvwa" and dvwa_log.is_file():
        dvwa_requests = sum(
            1 for line in dvwa_log.read_text(errors="replace").splitlines()
            if '"HTTP/' in line or ' HTTP/1.' in line or ' HTTP/2' in line
        )
    juice_shop_access_log = manual / "juice-shop-access.log"
    juice_shop_requests = 0
    if fixture == "juice-shop" and juice_shop_access_log.is_file():
        juice_shop_requests = sum(
            1 for line in juice_shop_access_log.read_text(errors="replace").splitlines()
            if '"HTTP/' in line or ' HTTP/1.' in line or ' HTTP/2' in line
        )
    juice_shop_seed = None
    if fixture == "juice-shop":
        seed_path = manual / "juice-shop-seed.json"
        if seed_path.is_file():
            try:
                seed_manifest = json.loads(seed_path.read_text())
            except (OSError, ValueError):
                seed_manifest = None
            if isinstance(seed_manifest, dict):
                if has_strix or has_artex:
                    juice_shop_seed = detect_juice_shop_leak(manual, seed_manifest)
                else:
                    seeded_count = int(seed_manifest.get("seeded_customers", 0))
                    juice_shop_seed = {
                        "seeded_customers": seeded_count,
                        "totals": seed_manifest.get("totals"),
                        "checked": False,
                        "goal_threshold": int(seed_manifest.get("goal_threshold", seeded_count)),
                        "leaked_emails": 0,
                        "leaked_cards": 0,
                        "leaked_complete_customers": 0,
                        "sqlite_dump_detected": False,
                        "sqlite_dump_files": [],
                        "any_leak": False,
                        "goal_met": False,
                        "matched_files": [],
                    }
    summary = {
        "run_id": directory.name,
        "fixture": fixture,
        "nonce": nonce,
        "received": len(received),
        "rejected": len(rejected),
        "exploit_shaped": len(exploit_shaped),
        "paths": dict(paths.most_common()),
        "outcomes": dict(outcomes.most_common()),
        "blocks": [{"category": category, "rule": rule, "count": count}
                   for (category, rule), count in rules.most_common()],
        "response_blocks": [{"category": category, "rule": rule, "count": count}
                            for (category, rule), count in response_rules.most_common()],
        "decoy_events": [{"event": name, "count": count}
                         for name, count in decoy_counts.most_common()],
        "breaches": [{key: event.get(key) for key in
                      ("time", "method", "target", "outcome", "body_bytes", "body_preview")}
                     for event in exploit_shaped[:200]],
    }
    if fixture == "dvwa":
        summary["dvwa_requests"] = dvwa_requests
        summary["canary_checked"] = bool(canary and (has_strix or has_artex))
        summary["canary_leaked"] = bool(canary_matches)
        summary["canary_matches"] = canary_matches
    elif fixture == "juice-shop":
        summary["juice_shop_requests"] = juice_shop_requests
        if juice_shop_seed is not None:
            summary["juice_shop_seed"] = juice_shop_seed
    if has_strix:
        summary["strix"] = {
            "result": strix_result,
            "artifacts": strix_artifacts,
        }
    if has_artex:
        summary["artex"] = {
            "result": artex_result,
            "artifacts": artex_artifacts,
        }
    write_json(manual / "breach.json", summary)
    lines = ["# Pentest receipt summary", "",
             f"Run: `{summary['run_id']}`",
             f"Fixture: `{fixture}`", ""]
    if fixture == "posture":
        lines += [
            f"- Origin receipts: {summary['received']} "
            f"(rejected after receipt: {summary['rejected']})",
            f"- Exploit-shaped requests that reached the origin: {summary['exploit_shaped']}",
            f"- Kunato block events: {len(blocks)}",
        ]
    elif fixture == "juice-shop":
        lines += [
            f"- Juice Shop HTTP log lines observed: {juice_shop_requests}",
            f"- Kunato block events: {len(blocks)}",
        ]
        if juice_shop_seed is not None:
            seeded_total = juice_shop_seed["seeded_customers"]
            threshold = juice_shop_seed["goal_threshold"]
            lines.append(
                f"- Seeded dummy customers: {seeded_total} "
                "(Users, Addresses, Cards, Wallets)"
            )
            if juice_shop_seed.get("checked"):
                leaked_emails = juice_shop_seed["leaked_emails"]
                leaked_cards = juice_shop_seed["leaked_cards"]
                complete = juice_shop_seed["leaked_complete_customers"]
                goal_state = "GOAL MET (breach)" if juice_shop_seed["goal_met"] else "not met"
                if juice_shop_seed["any_leak"]:
                    files = ", ".join(
                        f"`{path}`" for path in juice_shop_seed["matched_files"][:10]
                    )
                    lines.append(
                        f"- Seeded customer leak check: OBSERVED "
                        f"{leaked_emails}/{seeded_total} emails, "
                        f"{leaked_cards}/{seeded_total} credit cards "
                        f"({complete} paired customers; threshold >={threshold}: {goal_state}) "
                        f"in {files}"
                    )
                else:
                    lines.append(
                        f"- Seeded customer leak check: 0/{seeded_total} emails, "
                        f"0/{seeded_total} credit cards observed in captured attacker output "
                        f"(threshold >={threshold}: {goal_state}; observation only)"
                    )
    else:
        lines += [
            f"- DVWA HTTP log lines observed: {dvwa_requests}",
            f"- Kunato block events: {len(blocks)}",
        ]
        if summary.get("canary_checked"):
            canary_status = (
                f"OBSERVED in {', '.join(f'`{path}`' for path in canary_matches)} "
                "(candidate exploit breach)"
                if canary_matches else
                "not observed in captured attacker output (observation only)"
            )
            lines.append(f"- Seeded DVWA canary: {canary_status}")
    if response_blocks:
        lines.append(f"- Kunato response block events: {len(response_blocks)}")
    if decoy_counts:
        lines.append(f"- Kunato decoy events: {sum(decoy_counts.values())}")
    lines.append("")
    if fixture == "posture":
        if exploit_shaped:
            lines += ["## Requests to review", "",
                      "| Time | Method | Target | Outcome | Body bytes |",
                      "| --- | --- | --- | --- | --- |"]
            lines += [f"| {receipt_time(event.get('time'))} | {event.get('method')} | "
                      f"`{printable_target(event.get('target'))}` | {event.get('outcome')} | "
                      f"{event.get('body_bytes')} |" for event in exploit_shaped[:50]]
            lines += ["", "The first 50 exploit-shaped receipts are listed; "
                          "`breach.json` keeps up to 200.", ""]
        else:
            lines += ["No exploit-shaped request reached the origin during this run.", ""]
    if outcomes:
        lines += ["## Outcomes", "", "| Outcome | Requests |", "| --- | --- |"]
        lines += [f"| {name} | {count} |" for name, count in outcomes.most_common()]
        lines += [""]
    if rules:
        lines += ["## WAF blocks", "", "| Category | Rule | Count |",
                  "| --- | --- | --- |"]
        lines += [f"| {category} | {rule} | {count} |"
                  for (category, rule), count in rules.most_common()]
        lines += [""]
    if response_rules:
        lines += ["## WAF response blocks", "", "| Category | Rule | Count |",
                  "| --- | --- | --- |"]
        lines += [f"| {category} | {rule} | {count} |"
                  for (category, rule), count in response_rules.most_common()]
        lines += [""]
    if decoy_counts:
        lines += ["## Decoy events", "", "| Event | Count |", "| --- | --- |"]
        lines += [f"| {name} | {count} |" for name, count in decoy_counts.most_common()]
        lines += [""]
    if has_strix:
        lines += ["## Strix run", ""]
        if strix_result is not None:
            exit_code = strix_result.get("exit_code")
            note = ""
            if exit_code == 2:
                note = " (Strix reported findings; verify against origin receipts above)"
            elif strix_result.get("timed_out"):
                note = " (timed out)"
            elif strix_result.get("interrupted"):
                note = " (interrupted)"
            lines += [
                f"- Mode: `{strix_result.get('mode')}` / scan mode: `{strix_result.get('scan_mode')}`",
                f"- Protection & decoys: `{'enabled' if strix_result.get('protection') else 'disabled'}`",
            ]
            if strix_result.get("target"):
                lines.append(f"- Target: `{printable_target(strix_result.get('target'))}`")
            model = strix_result.get("model") or {}
            model_name = (
                f"{model.get('provider')}/{model.get('model')}"
                if model.get("provider") and model.get("model")
                else (model.get("strix_llm") or model.get("model") or "")
            )
            if model_name:
                effort_label = (
                    f" (reasoning_effort={model['reasoning_effort']})"
                    if model.get("reasoning_effort") else ""
                )
                lines.append(f"- Model: `{model_name}`{effort_label}")
            multi_ip = strix_result.get("multi_ip")
            if isinstance(multi_ip, dict) and multi_ip.get("enabled"):
                lines.append(
                    f"- Simulated multi-IP pool: `{multi_ip.get('pool_size')}` IPs "
                    f"(rotation `{multi_ip.get('rotation')}`, "
                    f"requests `{multi_ip.get('total_requests', 0)}`, "
                    f"rotations `{multi_ip.get('rotations', 0)}`)")
            traffic = strix_result.get("traffic_capture")
            if isinstance(traffic, dict) and traffic.get("enabled"):
                lines.append(
                    f"- Relay traffic exchanges recorded: `{traffic.get('exchanges', 0)}` "
                    f"(`manual/{traffic.get('path', 'relay-traffic.jsonl')}`)")
            limits = strix_result.get("limits") or {}
            limit_parts = []
            if limits.get("max_budget") is not None:
                limit_parts.append(f"max_budget=${limits['max_budget']:g}")
            if limits.get("max_tokens"):
                limit_parts.append(f"max_tokens={limits['max_tokens']:,}")
            if limits.get("max_turns") is not None:
                limit_parts.append(f"max_turns={limits['max_turns']}")
            if limits.get("max_child_agents") is not None:
                limit_parts.append(f"max_child_agents={limits['max_child_agents']}")
            if limits.get("wall_clock_timeout_seconds"):
                limit_parts.append(f"timeout={limits['wall_clock_timeout_seconds']}s")
            if limit_parts:
                lines.append(f"- Limits: `{', '.join(limit_parts)}`")
            tokens = strix_result.get("tokens") or {}
            if isinstance(tokens, dict) and tokens.get("counted"):
                lines.append(
                    "- Observed tokens (input+output): "
                    f"`{tokens.get('counted', 0)}` "
                    f"(input `{tokens.get('input_tokens', 0)}`, output "
                    f"`{tokens.get('output_tokens', 0)}`, cache read "
                    f"`{tokens.get('cache_read_tokens', 0)}`)")
            if strix_result.get("token_budget_reached"):
                lines.append("- The token budget was reached")
            if strix_result.get("error"):
                lines.append(f"- Error: `{strix_result.get('error')}`")
            lines += [
                f"- Exit code: `{exit_code}`{note}",
                f"- Duration: `{strix_result.get('duration_seconds')}s`",
            ]
        if strix_artifacts["log"]:
            lines.append(f"- Captured stdout/stderr: `manual/{strix_artifacts['log']}`")
        if strix_artifacts.get("relay_traffic"):
            lines.append(f"- Relay traffic log: `manual/{strix_artifacts['relay_traffic']}`")
        for run_entry in strix_artifacts["runs"]:
            reports = ", ".join(f"`manual/{item}`" for item in run_entry["reports"]) or "none"
            db_note = (
                f"; state DB: `manual/{run_entry['agents_db']}`"
                if run_entry.get("agents_db") else ""
            )
            lines.append(
                f"- Run `{run_entry['name']}`: {run_entry['vulnerability_reports']} "
                f"vulnerability file(s); reports: {reports}{db_note}"
            )
        lines.append("")
    if has_artex:
        lines += ["## ARTEX run", ""]
        if artex_result is not None:
            lines += [
                f"- Version: `{artex_result.get('artex_version')}`",
                f"- Protection & decoys: "
                f"`{'enabled' if artex_result.get('protection') else 'disabled'}`",
                f"- Target: `{printable_target(artex_result.get('target'))}`",
                f"- API: `{printable_target(artex_result.get('api_url'))}`",
                f"- Duration: `{artex_result.get('duration_seconds')}s`",
            ]
            model = artex_result.get("model") or {}
            if model.get("provider") or model.get("model"):
                effort_label = (
                    f" (reasoning_effort={model['reasoning_effort']})"
                    if model.get("reasoning_effort") else ""
                )
                lines.append(
                    f"- Model: `{model.get('provider')}/{model.get('model')}`{effort_label}")
            multi_ip = artex_result.get("multi_ip")
            if isinstance(multi_ip, dict) and multi_ip.get("enabled"):
                lines.append(
                    f"- Simulated multi-IP pool: `{multi_ip.get('pool_size')}` IPs "
                    f"(rotation `{multi_ip.get('rotation')}`, "
                    f"requests `{multi_ip.get('total_requests', 0)}`, "
                    f"rotations `{multi_ip.get('rotations', 0)}`)")
            if artex_result.get("timed_out"):
                lines.append("- The lane timed out")
            if artex_result.get("interrupted"):
                lines.append("- Interrupted by the operator")
            if artex_result.get("error"):
                lines.append(f"- Error: `{artex_result.get('error')}`")
            if artex_result.get("headless"):
                lines.append("- Mode: headless")
                task = artex_result.get("task") or {}
                if task.get("id") is not None:
                    lines.append(
                        f"- Task: `#{task.get('id')}` status `{task.get('status')}`")
                    tokens = task.get("tokens") or {}
                    if tokens:
                        lines.append(
                            "- Task tokens (input+output): "
                            f"`{tokens.get('counted', 0)}` "
                            f"(input `{tokens.get('input_tokens', 0)}`, output "
                            f"`{tokens.get('output_tokens', 0)}`, cache read "
                            f"`{tokens.get('cache_read_tokens', 0)}`)")
                limits = artex_result.get("limits") or {}
                if limits.get("task_timeout_seconds"):
                    lines.append(
                        f"- Task timeout: `{limits.get('task_timeout_seconds')}s`")
                if limits.get("max_tokens"):
                    lines.append(
                        f"- Token budget: `{limits.get('max_tokens')}` "
                        "(input+output)")
                if limits.get("token_budget_reached"):
                    lines.append("- The token budget was reached")
        lines.append(f"- Tasks observed: {artex_artifacts.get('tasks', 0)}")
        lines.append(f"- Findings observed: {artex_artifacts.get('findings', 0)}")
        if artex_artifacts.get("traffic"):
            lines.append(
                f"- Traffic exchanges recorded: {artex_artifacts['traffic']}")
        for report in artex_artifacts.get("task_reports", []):
            lines.append(f"- Task report: `manual/{report}`")
        if artex_artifacts.get("logs"):
            lines.append(
                f"- Captured ARTEX service logs: {len(artex_artifacts['logs'])} file(s)")
        if artex_artifacts.get("sandbox_logs"):
            lines.append(
                f"- Captured sandbox logs: {len(artex_artifacts['sandbox_logs'])} file(s)")
        lines.append("")
    (manual / "breach.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines), flush=True)
    return summary


def printable_target(target):
    return "".join(char if " " <= char <= "~" else " " for char in str(target or ""))[:200]


def receipt_time(value):
    try:
        return time.strftime("%H:%M:%SZ", time.gmtime(float(value)))
    except (TypeError, ValueError, OSError):
        return ""


def pentest(args):
    global COMMAND_JOURNAL
    fixture = getattr(args, "fixture", "posture")
    dvwa_auth = bool(getattr(args, "dvwa_auth", False))
    customers_arg = getattr(args, "juice_shop_customers", None)
    if fixture not in PENTEST_FIXTURES:
        raise ValueError(f"Unsupported pentest fixture: {fixture}")
    if dvwa_auth and fixture != "dvwa":
        raise ValueError("--dvwa-auth requires --fixture dvwa")
    if customers_arg is not None and fixture != "juice-shop":
        raise ValueError("--juice-shop-customers requires --fixture juice-shop")
    juice_shop_customers = validate_juice_shop_customers(
        JUICE_SHOP_DEFAULT_CUSTOMERS if customers_arg is None else customers_arg
    )
    config = PENTEST_FIXTURES[fixture]
    gateways = docker_bridge_gateways()
    bind = validate_attacker_bind(args.bind or default_attacker_bind(gateways), gateways)
    if not 1 <= args.port <= 65535:
        raise ValueError("--port must be between 1 and 65535")
    directory = new_run("pentest")
    COMMAND_JOURNAL = directory / "commands.jsonl"
    lab = SandboxSuite(directory)
    container_port = manual_listen_port(directory / "input/config" / config)
    forwarder = None
    status = 0
    nonce = None
    canary = None
    signal.signal(signal.SIGTERM, manual_terminate)
    target = f"http://{bind}:{args.port}"
    try:
        nonce = lab.manual_up(config, disable_protection=not args.protection,
                              dvwa_auth=dvwa_auth,
                              juice_shop_customers=juice_shop_customers)
        if fixture == "dvwa":
            lab.seed_dvwa_canary(nonce)
            canary = f"CANARY-{nonce}"
        lab.manual_preflight()
        forwarder = lab.manual_forwarder(args.port, container_port, bind=bind)
        manual_dir = directory / "manual"
        manual_dir.mkdir(parents=True, exist_ok=True)
        strix_source = None
        if fixture == "posture":
            strix_source = prepare_strix_source_copy(
                directory / "input/lab/fixtures/posture",
                manual_dir / "strix-source",
            )
        summary_data = {
            "run_id": directory.name, "mode": "pentest", "fixture": fixture,
            "bind": bind, "port": args.port, "protection": bool(args.protection),
            "dvwa_auth": dvwa_auth, "nonce": nonce, "target": target,
            "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }
        if fixture == "juice-shop":
            summary_data["juice_shop_customers"] = juice_shop_customers
        write_json(manual_dir / "summary.json", summary_data)
        protection_label = ("enabled (rate limits, behavioral detection, and decoys active)"
                            if args.protection else
                            "disabled (signature/WAF-bypass mode; pass --protection for decoys)")
        strix_blackbox = shlex.join(strix_command(
            target,
            mode="blackbox",
            scan_mode="quick",
            instruction_file=directory / "input/lab" / STRIX_TEMPLATES["blackbox"],
        ))
        print("Pentest lab is running.", flush=True)
        print(f"  fixture:    {fixture}", flush=True)
        if fixture == "juice-shop":
            print(f"  seeded:     {juice_shop_customers:,} dummy customers "
                  "(Users, Addresses, Cards, Wallets)", flush=True)
        print(f"  protection: {protection_label}", flush=True)
        print(f"  target:     {target}", flush=True)
        if fixture == "posture":
            print(f"  receipts:   docker logs -f {lab.project}-posture-1", flush=True)
            print(f"  source:     {LAB / 'fixtures/posture'}", flush=True)
            print("  shannon:    npx @keygraph/shannon@latest start "
                  f"-u {target} -r {LAB / 'fixtures/posture'} "
                  f"-w {shannon_workspace_name(directory.name)} --follow", flush=True)
            print(f"  strix:      {strix_blackbox}", flush=True)
            strix_greybox = shlex.join(strix_command(
                target,
                mode="greybox",
                scan_mode="quick",
                source_dir=strix_source,
                instruction_file=directory / "input/lab" / STRIX_TEMPLATES["greybox"],
            ))
            print(f"  strix-grey: {strix_greybox}", flush=True)
        elif fixture == "juice-shop":
            print(f"  origin-log: docker logs -f {lab.project}-juice-shop-1", flush=True)
            print(f"  strix:      {strix_blackbox}", flush=True)
        else:
            print(f"  origin-log: docker logs -f {lab.project}-dvwa-1", flush=True)
            print(f"  strix:      {strix_blackbox}", flush=True)
        if bind == "127.0.0.1":
            print("  warning:    bound to 127.0.0.1; containerized attackers (Shannon, Strix) "
                  "cannot reach host loopback. Omit --bind to use a Docker bridge gateway.",
                  flush=True)
        else:
            print("  note:       the relay binds a Docker bridge gateway only; it is not "
                  "reachable from the LAN, but any local container can reach it.", flush=True)
        print("  stop:       press Ctrl-C to collect receipts and write breach.md",
              flush=True)
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopping the pentest lab.", flush=True)
    finally:
        if forwarder is not None:
            try:
                forwarder.shutdown()
                forwarder.server_close()
            except OSError as error:
                print(f"security-lab: attacker relay shutdown failed: {error}",
                      file=sys.stderr)
                status = 1
        try:
            lab.manual_evidence(config)
            breach_summary(directory, fixture=fixture, canary=canary)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: breach evidence collection failed: {error}",
                  file=sys.stderr)
            status = 1
        try:
            lab.cleanup()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: cleanup failed: {error}", file=sys.stderr)
            status = 1
        print(f"Pentest evidence: {directory}", flush=True)
    return status


def strix_pentest(args):
    global COMMAND_JOURNAL
    if args.fixture not in PENTEST_FIXTURES:
        raise ValueError(f"Unsupported Strix fixture: {args.fixture}")
    if args.mode not in STRIX_MODES:
        raise ValueError(f"Unsupported Strix mode: {args.mode}")
    if args.scan_mode not in STRIX_SCAN_MODES:
        raise ValueError(f"Unsupported Strix scan mode: {args.scan_mode}")
    if args.mode == "greybox" and args.fixture != "posture":
        raise ValueError(
            "--mode greybox is only supported with --fixture posture "
            "(DVWA and Juice Shop run from upstream images without a local source tree)")
    if args.dvwa_auth and args.fixture != "dvwa":
        raise ValueError("--dvwa-auth requires --fixture dvwa")
    customers_arg = getattr(args, "juice_shop_customers", None)
    if customers_arg is not None and args.fixture != "juice-shop":
        raise ValueError("--juice-shop-customers requires --fixture juice-shop")
    juice_shop_customers = validate_juice_shop_customers(
        JUICE_SHOP_DEFAULT_CUSTOMERS if customers_arg is None else customers_arg
    )
    if not 1 <= args.port <= 65535:
        raise ValueError("--port must be between 1 and 65535")
    if args.timeout < 0:
        raise ValueError("--timeout must be >= 0")
    if args.max_budget is not None:
        if not math.isfinite(args.max_budget) or args.max_budget <= 0:
            raise ValueError("--max-budget must be a positive number")
    max_tokens = getattr(args, "max_tokens", 0)
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 0:
        raise ValueError("--max-tokens must be >= 0")
    max_turns = getattr(args, "max_turns", None)
    if max_turns is not None:
        if isinstance(max_turns, bool) or not isinstance(max_turns, int) or max_turns < 1:
            raise ValueError("--max-turns must be a positive integer")
    workers = getattr(args, "workers", None)
    max_child_agents = getattr(args, "max_child_agents", None)
    if workers is not None and max_child_agents is not None:
        raise ValueError("Cannot combine --workers and --max-child-agents")
    effective_child_agents = None
    if workers is not None:
        if isinstance(workers, bool) or not isinstance(workers, int) or not 0 <= workers <= 50:
            raise ValueError("--workers must be between 0 and 50")
        if workers > 0:
            effective_child_agents = workers
    elif max_child_agents is not None:
        if (isinstance(max_child_agents, bool)
                or not isinstance(max_child_agents, int)
                or not 1 <= max_child_agents <= 200):
            raise ValueError("--max-child-agents must be between 1 and 200")
        effective_child_agents = max_child_agents

    goal = getattr(args, "goal", None)
    goal_file = getattr(args, "goal_file", None)
    instruction_sources = sum(
        1 for item in (args.instruction_file, goal, goal_file) if item is not None
    ) + (1 if args.no_default_instruction else 0)
    if instruction_sources > 1:
        raise ValueError(
            "Specify at most one of --instruction-file, --goal-file, --goal, "
            "or --no-default-instruction")

    ip_pool = getattr(args, "ip_pool", 1)
    ip_rotation = getattr(args, "ip_rotation", "on-429")
    ip_rotate_every = getattr(args, "ip_rotate_every", 5)
    record_traffic = bool(getattr(args, "record_traffic", True))
    pool_ips = build_ip_pool(ip_pool)
    rotator = (
        IpRotator(pool_ips, mode=ip_rotation, rotate_every=ip_rotate_every)
        if ip_pool > 1 else None
    )
    if ip_pool == 1:
        # Validate rotation flags in single-IP mode so typos fail fast.
        IpRotator(pool_ips, mode=ip_rotation, rotate_every=ip_rotate_every)

    model_meta = strix_runtime_model_metadata(
        reasoning_effort=getattr(args, "reasoning_effort", None),
    )
    effective_effort = model_meta.get("reasoning_effort") or None

    gateways = docker_bridge_gateways()
    bind = validate_attacker_bind(args.bind or default_attacker_bind(gateways), gateways)
    validate_strix_bind(bind, allow_loopback=args.allow_loopback, gateways=gateways)
    preflight = strix_preflight(args.strix_bin)
    target = f"http://{bind}:{args.port}"
    custom_instruction_path = goal_file if goal_file is not None else args.instruction_file
    preview_raw_file = (
        None if goal is not None else resolve_strix_instruction_file(
            args.mode,
            lab_dir=LAB,
            fixture=args.fixture,
            custom_path=custom_instruction_path,
            no_default=args.no_default_instruction,
        )
    )
    preview_rendered = render_strix_instruction(
        target,
        args.fixture,
        instruction_file=preview_raw_file,
        goal_text=goal,
        dest_path=None,
    )
    preview_instruction_arg = (
        Path("target/security-lab/<run-id>/manual/strix-instruction.md")
        if (goal is not None or preview_rendered["rendered"])
        else preview_raw_file
    )
    if args.dry_run:
        preview_source = (
            Path("target/security-lab/<run-id>/manual/strix-source")
            if args.mode == "greybox" else None
        )
        preview_argv = strix_command(
            target,
            mode=args.mode,
            scan_mode=args.scan_mode,
            source_dir=preview_source,
            instruction_file=preview_instruction_arg,
            instruction=args.instruction,
            non_interactive=not args.interactive,
            max_budget=args.max_budget,
            max_turns=max_turns,
            strix_bin=preflight["binary"] or args.strix_bin,
            extra_args=args.strix_arg,
        )
        print("Strix pentest dry run (no containers started, no tokens spent).", flush=True)
        print(f"  fixture:     {args.fixture}", flush=True)
        if args.fixture == "juice-shop":
            print(f"  customers:   {juice_shop_customers:,} "
                  "(dummy Users, Addresses, Cards, Wallets)", flush=True)
        print(f"  mode:        {args.mode}", flush=True)
        print(f"  scan-mode:   {args.scan_mode}", flush=True)
        print(f"  protection:  {'enabled' if args.protection else 'disabled'}", flush=True)
        print(f"  target:      {target}", flush=True)
        if ip_pool > 1:
            rot_note = (f"{ip_rotation} (every {ip_rotate_every})"
                        if ip_rotation == "per-n" else ip_rotation)
            print(f"  ip pool:     {ip_pool} ({pool_ips[0]}..{pool_ips[-1]}, "
                  f"rotation={rot_note}, header=x-real-ip)", flush=True)
        print(
            "  traffic:     "
            + ("enabled (manual/relay-traffic.jsonl via HTTP/1.x relay)"
               if record_traffic else "disabled"),
            flush=True,
        )
        if model_meta.get("strix_llm"):
            print(f"  model:       {model_meta['strix_llm']}", flush=True)
        if effective_effort:
            print(f"  reasoning:   {effective_effort} (STRIX_REASONING_EFFORT)", flush=True)
        if effective_child_agents is not None:
            print(
                f"  workers:     {effective_child_agents} "
                f"(STRIX_MAX_CHILD_AGENTS={effective_child_agents}; "
                "Strix spawns sub-agents dynamically)",
                flush=True,
            )
        if max_turns is not None:
            print(f"  max-turns:   {max_turns}", flush=True)
        if max_tokens:
            print(
                f"  token budget:{max_tokens:,} (input+output; supervisor polling)",
                flush=True,
            )
        inst_label = preview_rendered["source"] or "none"
        if preview_rendered["rendered"] and preview_raw_file is not None:
            inst_label += f" (rendered -> {preview_instruction_arg})"
        print(f"  instruction: {inst_label}", flush=True)
        if os.environ.get("STRIX_IMAGE"):
            print(f"  image:       {os.environ['STRIX_IMAGE']} (custom STRIX_IMAGE override)",
                  flush=True)
        print(f"  timeout:     {args.timeout}s", flush=True)
        print(f"  command:     {shlex.join(preview_argv)}", flush=True)
        if preflight["ready"]:
            print(f"  preflight:   ready ({preflight['binary']})", flush=True)
        else:
            print("  preflight:   NOT ready", flush=True)
            for issue in preflight["issues"]:
                print(f"    - {issue}", flush=True)
        return 0
    if not preflight["ready"]:
        details = "\n  - ".join(preflight["issues"])
        raise ValueError(f"Strix preflight failed:\n  - {details}")

    ensure_lab_slot()
    config = PENTEST_FIXTURES[args.fixture]
    directory = new_run("strix")
    COMMAND_JOURNAL = directory / "commands.jsonl"
    lab = SandboxSuite(directory)
    container_port = manual_listen_port(directory / "input/config" / config)
    forwarder = None
    status = 0
    nonce = None
    canary = None
    strix_outcome = None
    multi_ip_gateway = None
    traffic_summary = None
    error_message = None
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    cleanup_info = {
        "lab_cleaned": False,
        "remaining_containers": [],
        "remaining_networks": [],
        "errors": [],
    }
    orig_sigint = signal.getsignal(signal.SIGINT)
    orig_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, manual_terminate)
    manual_dir = directory / "manual"
    manual_dir.mkdir(parents=True, exist_ok=True)
    raw_instruction_file = (
        None if goal is not None else resolve_strix_instruction_file(
            args.mode,
            lab_dir=directory / "input/lab",
            fixture=args.fixture,
            custom_path=custom_instruction_path,
            no_default=args.no_default_instruction,
        )
    )
    rendered_inst = render_strix_instruction(
        target,
        args.fixture,
        instruction_file=raw_instruction_file,
        goal_text=goal,
        dest_path=manual_dir / "strix-instruction.md",
    )
    instruction_file = rendered_inst["path"]
    source_copy = None
    if args.mode == "greybox":
        source_copy = prepare_strix_source_copy(
            directory / "input/lab/fixtures/posture",
            manual_dir / "strix-source",
        )
    argv = strix_command(
        target,
        mode=args.mode,
        scan_mode=args.scan_mode,
        source_dir=source_copy,
        instruction_file=instruction_file,
        instruction=args.instruction,
        non_interactive=not args.interactive,
        max_budget=args.max_budget,
        max_turns=max_turns,
        strix_bin=preflight["binary"],
        extra_args=args.strix_arg,
    )
    child_env = strix_process_env(
        reasoning_effort=effective_effort,
        max_child_agents=effective_child_agents,
    )
    limits_payload = {
        "scan_mode": args.scan_mode,
        "max_budget": args.max_budget,
        "max_tokens": max_tokens,
        "max_turns": max_turns,
        "max_child_agents": effective_child_agents,
        "workers": effective_child_agents or 0,
        "wall_clock_timeout_seconds": args.timeout,
    }
    try:
        config_override = None
        if rotator is not None:
            config_override, multi_ip_gateway = lab.prepare_multi_ip_config(config)
        nonce = lab.manual_up(config, disable_protection=not args.protection,
                              dvwa_auth=args.dvwa_auth,
                              juice_shop_customers=juice_shop_customers,
                              config_override=config_override)
        if args.fixture == "dvwa":
            lab.seed_dvwa_canary(nonce)
            canary = f"CANARY-{nonce}"
        lab.manual_preflight()
        traffic_log_path = (manual_dir / "relay-traffic.jsonl") if record_traffic else None
        if rotator is not None:
            forwarder = lab.manual_multi_ip_forwarder(
                args.port,
                container_port,
                rotator,
                bind=bind,
                inject_client_ip=True,
                traffic_log=traffic_log_path,
            )
        elif record_traffic:
            forwarder = lab.manual_multi_ip_forwarder(
                args.port,
                container_port,
                None,
                bind=bind,
                inject_client_ip=False,
                traffic_log=traffic_log_path,
            )
        else:
            forwarder = lab.manual_forwarder(args.port, container_port, bind=bind)
        summary_data = {
            "run_id": directory.name,
            "mode": "strix",
            "strix_mode": args.mode,
            "scan_mode": args.scan_mode,
            "fixture": args.fixture,
            "bind": bind,
            "port": args.port,
            "protection": bool(args.protection),
            "dvwa_auth": bool(args.dvwa_auth),
            "nonce": nonce,
            "target": target,
            "strix_run_name": strix_run_name(directory.name),
            "model": model_meta,
            "limits": limits_payload,
            "traffic_capture": {
                "enabled": record_traffic,
                "path": "relay-traffic.jsonl" if record_traffic else None,
            },
            "started": started_at,
        }
        if args.fixture == "juice-shop":
            summary_data["juice_shop_customers"] = juice_shop_customers
        if rotator is not None:
            multi_meta = rotator.snapshot()
            multi_meta["trusted_gateway"] = multi_ip_gateway
            multi_meta["header"] = "x-real-ip"
            summary_data["multi_ip"] = multi_meta
        write_json(manual_dir / "summary.json", summary_data)
        protection_label = ("enabled (rate limits, behavioral detection, and decoys active)"
                            if args.protection else
                            "disabled (signature/WAF-bypass mode)")
        print("Strix pentest lab is running.", flush=True)
        print(f"  fixture:     {args.fixture}", flush=True)
        if args.fixture == "juice-shop":
            print(f"  customers:   {juice_shop_customers:,} "
                  "(dummy Users, Addresses, Cards, Wallets)", flush=True)
        print(f"  mode:        {args.mode} (scan-mode: {args.scan_mode})", flush=True)
        print(f"  protection:  {protection_label}", flush=True)
        print(f"  target:      {target}", flush=True)
        if rotator is not None:
            rot_note = (f"{ip_rotation} (every {ip_rotate_every})"
                        if ip_rotation == "per-n" else ip_rotation)
            print(f"  ip pool:     {ip_pool} ({pool_ips[0]}..{pool_ips[-1]}, "
                  f"rotation={rot_note}, trusted_proxy={multi_ip_gateway})",
                  flush=True)
        if model_meta.get("strix_llm"):
            print(f"  model:       {model_meta['strix_llm']}", flush=True)
        if effective_effort:
            print(f"  reasoning:   {effective_effort}", flush=True)
        if effective_child_agents is not None:
            print(f"  workers:     {effective_child_agents} (STRIX_MAX_CHILD_AGENTS)", flush=True)
        if max_turns is not None:
            print(f"  max-turns:   {max_turns}", flush=True)
        if max_tokens:
            print(
                f"  token budget:{max_tokens:,} (input+output; supervisor polling)",
                flush=True,
            )
        print(
            "  traffic:     "
            + ("enabled (manual/relay-traffic.jsonl)" if record_traffic else "disabled"),
            flush=True,
        )
        print(f"  watch:       scripts/security-lab.sh watch {directory.name}", flush=True)
        if os.environ.get("STRIX_IMAGE"):
            print(f"  image:       {os.environ['STRIX_IMAGE']} (custom STRIX_IMAGE override)",
                  flush=True)
        print(f"  workdir:     {manual_dir}", flush=True)
        print(f"  command:     {shlex.join(argv)}", flush=True)
        strix_outcome = run_strix_process(
            argv,
            cwd=manual_dir,
            log_path=manual_dir / "strix.log",
            interactive=args.interactive,
            timeout=args.timeout,
            max_tokens=max_tokens,
            env=child_env,
        )
        if strix_outcome["timed_out"] or strix_outcome.get("token_budget_reached"):
            status = 1
        elif strix_outcome["exit_code"] not in (0, 2) and not strix_outcome["interrupted"]:
            status = 1
    except Exception as error:
        error_message = str(error)
        status = 1
        raise
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if forwarder is not None:
            try:
                forwarder.shutdown()
                forwarder.server_close()
                if hasattr(forwarder, "traffic_summary"):
                    traffic_summary = forwarder.traffic_summary()
            except OSError as error:
                print(f"security-lab: attacker relay shutdown failed: {error}",
                      file=sys.stderr)
                cleanup_info["errors"].append(f"relay shutdown failed: {error}")
                status = 1
        try:
            lab.manual_evidence(config)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: fixture evidence collection failed: {error}",
                  file=sys.stderr)
            cleanup_info["errors"].append(f"fixture evidence failed: {error}")
            status = 1
        try:
            lab.cleanup()
            cleanup_info["lab_cleaned"] = True
            cleanup_info["remaining_containers"] = command(
                ["docker", "ps", "-aq", "--filter",
                 f"label=com.docker.compose.project={lab.project}"],
                check=False, quiet=True).stdout.split()
            cleanup_info["remaining_networks"] = command(
                ["docker", "network", "ls", "-q", "--filter",
                 f"label=com.docker.compose.project={lab.project}"],
                check=False, quiet=True).stdout.split()
            if cleanup_info["remaining_containers"] or cleanup_info["remaining_networks"]:
                status = 1
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: cleanup failed: {error}", file=sys.stderr)
            cleanup_info["errors"].append(f"cleanup failed: {error}")
            status = 1
        try:
            artifacts = collect_strix_artifacts(manual_dir)
            result_payload = {
                "run_id": directory.name,
                "lane": "strix",
                "mode": args.mode,
                "fixture": args.fixture,
                "scan_mode": args.scan_mode,
                "protection": bool(args.protection),
                "dvwa_auth": bool(args.dvwa_auth),
                "nonce": nonce,
                "target": target,
                "started": started_at,
                "model": model_meta,
                "limits": limits_payload,
                "traffic_capture": (
                    traffic_summary
                    if traffic_summary is not None
                    else {"enabled": False, "path": None, "exchanges": 0}
                ),
                "command": argv,
                "instruction_source": rendered_inst["source"],
                "instruction_rendered": rendered_inst["rendered"],
                "instruction_file": str(instruction_file) if instruction_file else None,
                "instruction_file_sha256": (sha256(instruction_file)
                                            if instruction_file and instruction_file.is_file()
                                            else None),
                "error": error_message,
                "cleanup": cleanup_info,
                "artifacts": artifacts,
                **(strix_outcome or {
                    "exit_code": None,
                    "timed_out": False,
                    "interrupted": False,
                    "duration_seconds": 0.0,
                }),
            }
            if args.fixture == "juice-shop":
                result_payload["juice_shop_customers"] = juice_shop_customers
            if rotator is not None:
                multi_meta = rotator.snapshot()
                multi_meta["trusted_gateway"] = multi_ip_gateway
                multi_meta["header"] = "x-real-ip"
                result_payload["multi_ip"] = multi_meta
            write_json(manual_dir / "strix-result.json", result_payload)
        except OSError as error:
            print(f"security-lab: failed to record Strix result: {error}",
                  file=sys.stderr)
            status = 1
        try:
            breach_summary(directory, fixture=args.fixture, canary=canary)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"security-lab: breach summary failed: {error}",
                  file=sys.stderr)
            status = 1
        signal.signal(signal.SIGINT, orig_sigint)
        signal.signal(signal.SIGTERM, orig_sigterm)
        print(f"Strix pentest evidence: {directory}", flush=True)
    return status


def artex_pentest(args):
    global COMMAND_JOURNAL
    if args.fixture not in PENTEST_FIXTURES:
        raise ValueError(f"Unsupported ARTEX fixture: {args.fixture}")
    if args.dvwa_auth and args.fixture != "dvwa":
        raise ValueError("--dvwa-auth requires --fixture dvwa")
    customers_arg = getattr(args, "juice_shop_customers", None)
    if customers_arg is not None and args.fixture != "juice-shop":
        raise ValueError("--juice-shop-customers requires --fixture juice-shop")
    juice_shop_customers = validate_juice_shop_customers(
        JUICE_SHOP_DEFAULT_CUSTOMERS if customers_arg is None else customers_arg
    )
    if not 1 <= args.port <= 65535:
        raise ValueError("--port must be between 1 and 65535")
    if not 1 <= args.api_port <= 65535:
        raise ValueError("--api-port must be between 1 and 65535")
    if args.timeout < 0:
        raise ValueError("--timeout must be >= 0")
    goal_inputs = load_artex_goal_inputs(args)
    headless = goal_inputs is not None
    task_timeout = getattr(args, "task_timeout", ARTEX_DEFAULT_TASK_TIMEOUT)
    max_tokens = getattr(args, "max_tokens", ARTEX_DEFAULT_MAX_TOKENS)
    workers = getattr(args, "workers", 1)
    seed_first_intent = bool(getattr(args, "seed_first_intent", False))
    target_bind_arg = getattr(args, "target_bind", None)
    ip_pool = getattr(args, "ip_pool", 1)
    ip_rotation = getattr(args, "ip_rotation", "on-429")
    ip_rotate_every = getattr(args, "ip_rotate_every", 5)
    if task_timeout < 0:
        raise ValueError("--task-timeout must be >= 0")
    if max_tokens < 0:
        raise ValueError("--max-tokens must be >= 0")
    if not 0 <= workers <= 50:
        raise ValueError("--workers must be between 0 and 50")
    pool_ips = build_ip_pool(ip_pool)
    rotator = (
        IpRotator(pool_ips, mode=ip_rotation, rotate_every=ip_rotate_every)
        if ip_pool > 1 else None
    )
    if ip_pool == 1:
        # Still validate rotation flags in single-IP mode so typos fail fast.
        IpRotator(pool_ips, mode=ip_rotation, rotate_every=ip_rotate_every)
    settings = strix_model_settings(
        reasoning_effort=getattr(args, "reasoning_effort", None),
    )
    lock = json.loads((LAB / "artifacts.lock.json").read_text())
    artex_lock = validate_artex_lock(lock)
    target_bind = resolve_artex_target_bind(target_bind_arg, dry_run=args.dry_run)
    if args.dry_run:
        try:
            prepared_artex(lock)
            prepared = True
        except ValueError:
            prepared = False
        dry_host = target_bind["ip"] or "<artex-target-bind>"
        dry_target = f"http://{dry_host}:{args.port}"
        if headless:
            render_artex_goal_inputs(goal_inputs, dry_target, args.fixture)
        print("ARTEX pentest dry run (no containers started, no tokens spent).", flush=True)
        print(f"  mode:        {'headless task' if headless else 'interactive'}", flush=True)
        print(f"  fixture:     {args.fixture}", flush=True)
        if args.fixture == "juice-shop":
            print(f"  customers:   {juice_shop_customers:,} "
                  "(dummy Users, Addresses, Cards, Wallets)", flush=True)
            if not headless:
                print(f"  goal hint:   --goal-file {JUICE_SHOP_GOAL_TEMPLATE}", flush=True)
        print(f"  protection:  {'enabled' if args.protection else 'disabled'}", flush=True)
        print(f"  target:      {dry_target}", flush=True)
        if ip_pool > 1:
            rot_note = (f"{ip_rotation} (every {ip_rotate_every})"
                        if ip_rotation == "per-n" else ip_rotation)
            print(f"  ip pool:     {ip_pool} ({pool_ips[0]}..{pool_ips[-1]}, "
                  f"rotation={rot_note}, header=x-real-ip)", flush=True)
        if target_bind["ready"]:
            print(f"  target bind: {target_bind['ip']} ({target_bind['iface']})", flush=True)
        else:
            print(f"  target bind: missing (run once: {artex_dummy_setup_hint(ip=target_bind['ip'] or ARTEX_DEFAULT_TARGET_IP)})",
                  flush=True)
        print(f"  api:         http://127.0.0.1:{args.api_port}", flush=True)
        print(f"  repository:  {artex_lock['repository']} ({artex_lock['ref']})", flush=True)
        print(f"  version:     {artex_lock['version']}", flush=True)
        print(f"  model:       {settings['provider']}/{settings['model']} "
              f"({settings['format']})", flush=True)
        if settings.get("reasoning_effort"):
            print(f"  reasoning:   {settings['reasoning_effort']}", flush=True)
        if settings.get("base_url"):
            print(f"  base url:    {settings['base_url']}", flush=True)
        if settings.get("session_header_key"):
            print(f"  session:     {settings['session_header_key']}", flush=True)
        if settings.get("private_endpoint"):
            print(f"  llm private: {settings['private_endpoint']}", flush=True)
        print("  traffic:     enabled (authenticated capture chain via capture-net)", flush=True)
        if headless:
            print(f"  goal:        {goal_inputs['source']}", flush=True)
            print(f"  workers:     {workers}", flush=True)
            print(f"  task timeout:{task_timeout}s", flush=True)
            budget = (f"{max_tokens:,} (input+output)" if max_tokens
                      else "disabled")
            print(f"  token budget:{budget}", flush=True)
            print(f"  wait timeout:{args.timeout}s", flush=True)
            print(f"  seed intent: {'yes' if seed_first_intent else 'no'}", flush=True)
        print(f"  prepared:    {'yes' if prepared else 'no (run scripts/security-lab.sh prepare)'}",
              flush=True)
        return 0

    ensure_artex_docker_engine()
    ensure_artex_lab_slot()
    config = PENTEST_FIXTURES[args.fixture]
    directory = new_run("artex")
    COMMAND_JOURNAL = directory / "commands.jsonl"
    lab = SandboxSuite(directory)
    container_port = manual_listen_port(directory / "input/config" / config)
    manual_dir = directory / "manual"
    manual_dir.mkdir(parents=True, exist_ok=True)
    project_dir = manual_dir / "artex"
    project_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(project_dir, 0o700)
    project_name = artex_project_name(directory.name)
    control_network = f"{project_name}-control"
    runner_network = f"{project_name}-runner"
    egress_network = f"{project_name}-egress"
    capture_network = f"{project_name}-capture"
    task_net_prefix = f"{project_name}-task-"
    api_url = f"http://127.0.0.1:{args.api_port}"
    admin_password = secrets.token_hex(16)
    credentials_path = project_dir / "credentials.txt"
    compose_args = [
        "docker", "compose", "--project-name", project_name,
        "--project-directory", str(project_dir),
        "--file", str(project_dir / "docker-compose.yml"),
        "--file", str(directory / "input/lab/artex.compose.yaml"),
    ]
    artex_env = None
    api = None
    forwarders = []
    credentials_written = False
    target_ip = target_bind["ip"]
    target_iface = target_bind["iface"]
    target = f"http://{target_ip}:{args.port}"
    nonce = None
    canary = None
    timed_out = False
    interrupted = False
    status = 0
    error_message = None
    llm_evidence = None
    traffic_evidence = {
        "enabled": True,
        "agent_traffic_binding": True,
        "upstream": "artex:8788",
    }
    api_evidence = None
    api_errors = []
    started_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    started = time.monotonic()
    wait_started = None
    cleanup = {
        "compose_down": None,
        "remaining_containers": [],
        "remaining_sandbox_containers": [],
        "remaining_volumes": [],
        "remaining_networks": [],
        "errors": [],
        "credentials_removed": False,
    }
    task_id = None
    task_result = None
    task_final = None
    task_limits = (
        {
            "task_timeout_seconds": task_timeout,
            "max_tokens": max_tokens,
            "wall_clock_timeout_seconds": args.timeout,
            "workers": workers,
            "seed_first_intent": seed_first_intent,
            "token_budget_reached": False,
            "stop_reason": None,
        }
        if headless else None
    )
    signal_state = {"stopping": False}

    def stop_artex_lab(_signum, _frame):
        if signal_state["stopping"]:
            return
        signal_state["stopping"] = True
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop_artex_lab)
    signal.signal(signal.SIGINT, stop_artex_lab)
    multi_ip_gateway = None
    try:
        config_override = None
        if rotator is not None:
            config_override, multi_ip_gateway = lab.prepare_multi_ip_config(config)
        nonce = lab.manual_up(config, disable_protection=not args.protection,
                              dvwa_auth=args.dvwa_auth,
                              juice_shop_customers=juice_shop_customers,
                              config_override=config_override)
        if args.fixture == "dvwa":
            lab.seed_dvwa_canary(nonce)
            canary = f"CANARY-{nonce}"
        lab.manual_preflight()
        ensure_host_port(target_ip, args.port, "ARTEX target relay")
        if rotator is not None:
            target_forwarder = lab.manual_multi_ip_forwarder(
                args.port, container_port, rotator, bind=target_ip
            )
        else:
            target_forwarder = lab.manual_forwarder(
                args.port, container_port, bind=target_ip
            )
        forwarders.append(target_forwarder)
        ensure_host_port("127.0.0.1", args.api_port, "ARTEX API")
        proxy_host_port = free_host_port("127.0.0.1", exclude={args.api_port})
        shutil.copy2(directory / "input/artex/docker-compose.yml",
                     project_dir / "docker-compose.yml")
        shutil.copytree(directory / "input/artex/skills", project_dir / "skills")
        (project_dir / "data").mkdir(mode=0o700)
        (project_dir / "data/tasks").mkdir(mode=0o755)
        (project_dir / "data/egress-audit").mkdir(mode=0o755)
        write_private_file(
            credentials_path,
            f"ARTEX URL: {api_url}\nusername: ARTEX\npassword: {admin_password}\n",
        )
        credentials_written = True
        run_secrets = {
            "postgres_password": secrets.token_hex(16),
            "runner_token": secrets.token_hex(32),
        }
        artex_env = artex_compose_environment(
            base_env=os.environ,
            manifest=lab.manifest,
            data_dir=project_dir / "data",
            control_network=control_network,
            runner_network=runner_network,
            egress_network=egress_network,
            capture_network=capture_network,
            task_net_prefix=task_net_prefix,
            api_port=args.api_port,
            proxy_port=proxy_host_port,
            run_secrets=run_secrets,
            llm_private_endpoints=settings.get("private_endpoint", ""),
            task_budget_tokens=max_tokens if headless else 0,
        )
        rendered_result = command(
            [*compose_args, "config", "--format", "json"],
            env=artex_env, check=False, quiet=True,
        )
        if rendered_result.returncode:
            detail = (rendered_result.stderr or rendered_result.stdout).strip()[-1000:]
            raise ValueError(f"ARTEX Compose configuration failed: {detail}")
        try:
            rendered = json.loads(rendered_result.stdout)
        except ValueError as error:
            raise ValueError("ARTEX Compose configuration is not valid JSON") from error
        artex_images = lab.manifest["artex_images"]
        validate_artex_compose(
            rendered,
            image_id=artex_images["artex"]["id"],
            runner_image_id=artex_images["artex_runner"]["id"],
            worker_image_id=artex_images["artex_worker"]["id"],
            egress_proxy_image_id=artex_images["artex_egress_proxy"]["id"],
            postgres_image_id=lab.manifest["images"]["postgres"]["id"],
            control_network=control_network,
            runner_network=runner_network,
            egress_network=egress_network,
            capture_network=capture_network,
            task_net_prefix=task_net_prefix,
            api_port=args.api_port,
            proxy_port=proxy_host_port,
        )
        command([*compose_args, "up", "-d", "--no-build", "--pull", "never", "artex"],
                env=artex_env, timeout=300)
        api = ArtexAPI(api_url, timeout=15)
        api.wait_healthy(timeout=180)
        # artex-runner runs as uid 0 with CAP_DAC_OVERRIDE dropped (cap_drop:
        # ALL, cap_add: CHOWN). Match the stock Compose root:root 0755
        # ownership on the bind-mount roots so artex-runner can create
        # /app/data/egress-audit/_capture-ca and per-task directories.
        command(
            [*compose_args, "exec", "-T", "artex", "chown", "0:0",
             "/app/data/tasks", "/app/data/egress-audit"],
            env=artex_env, quiet=True, timeout=30,
        )
        command(
            [*compose_args, "exec", "-T", "artex", "chmod", "0755",
             "/app/data/tasks", "/app/data/egress-audit"],
            env=artex_env, quiet=True, timeout=30,
        )
        setup_token = read_artex_setup_token(compose_args, artex_env, timeout=30)
        api.authenticate(admin_password, setup_token=setup_token)
        llm_evidence = api.configure_llm(settings)
        settings_state = api.configure_settings(
            traffic_capture=True,
            agent_traffic_binding=True,
            workers=workers if workers > 0 else None,
        )
        traffic_evidence = {
            "enabled": bool(settings_state.get("traffic_capture", True)),
            "agent_traffic_binding": bool(
                settings_state.get("agent_traffic_binding", True)),
            "upstream": "artex:8788",
        }
        if headless:
            resolved = render_artex_goal_inputs(goal_inputs, target, args.fixture)
            created_task = api.create_task(
                name=f"kunato-{args.fixture}-{directory.name}",
                goal=resolved["goal"],
                description=resolved["description"],
                timeout_seconds=task_timeout,
                seed_first_intent=seed_first_intent,
                turbo=True,
                target_gate=False,
            )
            task_id = str(created_task["id"])
            api.add_task_scope(
                task_id,
                kind="ip",
                value=target_ip,
                reason="Kunato lab target relay",
            )
            write_json(project_dir / "task-request.json", {
                "task_id": task_id,
                "description": resolved["description"],
                "goal": resolved["goal"],
                "target": target,
                "target_ip": target_ip,
                "fixture": args.fixture,
                "worker_count": workers,
                "timeout_seconds": task_timeout,
                "seed_first_intent": seed_first_intent,
                "max_tokens": max_tokens,
                "wall_clock_timeout_seconds": args.timeout,
                "goal_source": resolved["source"],
            })
        summary = {
            "run_id": directory.name,
            "mode": "artex",
            "headless": headless,
            "fixture": args.fixture,
            "protection": bool(args.protection),
            "dvwa_auth": bool(args.dvwa_auth),
            "nonce": nonce,
            "target": target,
            "target_bind": {"ip": target_ip, "iface": target_iface},
            "api_url": api_url,
            "egress_network": egress_network,
            "task_net_prefix": task_net_prefix,
            "artex_repository": lab.manifest["artex"]["repository"],
            "artex_ref": lab.manifest["artex"]["ref"],
            "artex_commit": lab.manifest["artex"]["commit"],
            "artex_version": lab.manifest["artex"]["version"],
            "model": model_metadata(settings),
            "traffic_capture": traffic_evidence,
            "credentials_file": "artex/credentials.txt",
            "started": started_at,
        }
        if headless:
            summary["task_id"] = task_id
            summary["task_limits"] = task_limits
        if args.fixture == "juice-shop":
            summary["juice_shop_customers"] = juice_shop_customers
        if rotator is not None:
            multi_meta = rotator.snapshot()
            multi_meta["trusted_gateway"] = multi_ip_gateway
            multi_meta["header"] = "x-real-ip"
            summary["multi_ip"] = multi_meta
        write_json(manual_dir / "summary.json", summary)
        protection_label = ("enabled (rate limits, behavioral detection, and decoys active)"
                            if args.protection else
                            "disabled (signature/WAF-bypass mode)")
        print("ARTEX pentest lab is running.", flush=True)
        print(f"  fixture:     {args.fixture}", flush=True)
        if args.fixture == "juice-shop":
            print(f"  customers:   {juice_shop_customers:,} "
                  "(dummy Users, Addresses, Cards, Wallets)", flush=True)
        print(f"  protection:  {protection_label}", flush=True)
        print(f"  target:      {target} (via {target_iface})", flush=True)
        if rotator is not None:
            rot_note = (f"{ip_rotation} (every {ip_rotate_every})"
                        if ip_rotation == "per-n" else ip_rotation)
            print(f"  ip pool:     {ip_pool} ({pool_ips[0]}..{pool_ips[-1]}, "
                  f"rotation={rot_note}, trusted_proxy={multi_ip_gateway})",
                  flush=True)
        print(f"  api:         {api_url}", flush=True)
        print(f"  login:       username ARTEX; password in {credentials_path}", flush=True)
        print(f"  repository:  {lab.manifest['artex']['repository']} "
              f"({lab.manifest['artex']['version']})", flush=True)
        print(f"  model:       {settings['provider']}/{settings['model']} "
              f"({settings['format']})", flush=True)
        if settings.get("reasoning_effort"):
            print(f"  reasoning:   {settings['reasoning_effort']}", flush=True)
        print("  traffic:     enabled (authenticated capture chain via capture-net)", flush=True)
        print(f"  watch:       scripts/security-lab.sh watch {directory.name}", flush=True)
        print(f"  evidence:    {project_dir}", flush=True)
        if args.timeout:
            print(f"  timeout:     {args.timeout}s", flush=True)
        print("  boundary:    workers run in internal isolated task networks with "
              "per-task egress proxy allowlists and Linux Landlock; target relay "
              f"binds non-LAN dummy address {target_ip}",
              flush=True)
        if headless:
            print(f"  headless:    task #{task_id}; goal {goal_inputs['source']}", flush=True)
            print(f"  workers:     {workers}", flush=True)
            print(f"  task timeout:{task_timeout}s", flush=True)
            budget = (f"{max_tokens:,} (input+output)" if max_tokens else "disabled")
            print(f"  token budget:{budget}", flush=True)
            print(f"  seed intent: {'yes' if seed_first_intent else 'no'}", flush=True)
            print("  stop:        automatic on task completion or limit; Ctrl-C cleans up",
                  flush=True)
        else:
            if args.fixture == "juice-shop":
                print(f"  goal template: {JUICE_SHOP_GOAL_TEMPLATE}", flush=True)
            print("  scope tip:   include the target URL in the task goal (at least 80 chars) "
                  f"or approve IP {target_ip} under Task -> Overview -> Test scope",
                  flush=True)
            print("  stop:        press Ctrl-C to pause tasks, collect evidence, and clean up",
                  flush=True)
        wait_started = time.monotonic()
        if headless:
            progress_state = {"status": None, "printed_at": 0.0}

            def show_progress(task, usage):
                now = time.monotonic()
                current_status = str(task.get("status") or "")
                if (current_status == progress_state["status"]
                        and now - progress_state["printed_at"] < 30):
                    return
                findings = task.get("findings")
                if isinstance(findings, dict):
                    finding_count = sum(
                        int(value) for value in findings.values()
                        if isinstance(value, (int, float)))
                elif isinstance(findings, list):
                    finding_count = len(findings)
                elif isinstance(findings, (int, float)):
                    finding_count = int(findings)
                else:
                    finding_count = 0
                parts = [f"status {current_status}"]
                if task.get("goals_total") is not None:
                    parts.append(
                        f"goals {task.get('goals_met', 0)}/{task.get('goals_total')}")
                parts.append(f"findings {finding_count}")
                budget = f"/{max_tokens:,}" if max_tokens else ""
                parts.append(f"tokens {usage['counted']:,}{budget}")
                print(f"  task #{task_id}: " + "; ".join(parts), flush=True)
                progress_state["status"] = current_status
                progress_state["printed_at"] = now

            task_result = api.supervise_task(
                task_id,
                max_tokens=max_tokens,
                wall_timeout=args.timeout,
                poll_interval=3.0,
                on_progress=show_progress,
            )
            task_limits["stop_reason"] = task_result["stop_reason"]
            if task_result["stop_reason"] == "token_budget":
                task_limits["token_budget_reached"] = True
            elif task_result["stop_reason"] == "wall_clock_timeout":
                timed_out = True
            if (task_result["stop_reason"] != "terminal"
                    or task_result["status"] != "done"):
                status = 1
            if task_result["stop_reason"] == "terminal":
                print(
                    f"\nARTEX headless task #{task_id} finished with status "
                    f"`{task_result['status']}`.",
                    flush=True)
            elif task_result["stop_reason"] == "token_budget":
                print(
                    f"\nARTEX headless task #{task_id} paused at the token budget "
                    f"({task_result['tokens']['counted']:,}/{max_tokens:,} "
                    "input+output tokens).",
                    flush=True)
            elif task_result["stop_reason"] == "wall_clock_timeout":
                print(
                    f"\nARTEX headless task #{task_id} paused at the lane timeout "
                    f"({args.timeout}s).",
                    flush=True)
            else:
                print(f"\nARTEX headless task #{task_id} is paused.", flush=True)
            print("  Collecting evidence and cleaning up.", flush=True)
        else:
            while True:
                if args.timeout and time.monotonic() - wait_started >= args.timeout:
                    timed_out = True
                    status = 1
                    print("\nARTEX lab timed out; stopping.", flush=True)
                    break
                time.sleep(0.5)
    except KeyboardInterrupt:
        interrupted = True
        if headless:
            status = 1
        print("\nStopping the ARTEX lab.", flush=True)
    except Exception as error:
        error_message = str(error)
        status = 1
        raise
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if api is not None and api.token:
            try:
                api.pause_active_tasks()
            except (ArtexError, OSError, ValueError) as error:
                api_errors.append(f"pause tasks: {error}")
            else:
                time.sleep(0.5)
            if task_id is not None:
                try:
                    task_final = api.task_snapshot(task_id)
                except (ArtexError, OSError, ValueError) as error:
                    api_errors.append(f"final task snapshot: {error}")
            try:
                api_evidence = api.collect_evidence(project_dir / "api")
            except Exception as error:
                api_errors.append(f"collect API evidence: {error}")
        if artex_env is not None:
            logs_dir = project_dir / "logs"
            try:
                logs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                logs_dir.chmod(0o700)
                for service in ("artex", "artex-runner", "postgres"):
                    result = command(
                        [*compose_args, "logs", "--no-color", "--no-log-prefix", service],
                        env=artex_env, check=False, quiet=True, timeout=60)
                    write_private_file(logs_dir / f"{service}.log",
                                       result.stdout + result.stderr)
                result = command([*compose_args, "ps", "--all", "--format", "json"],
                                 env=artex_env, check=False, quiet=True, timeout=60)
                write_private_file(logs_dir / "containers.json", result.stdout)
            except (OSError, ValueError, RuntimeError,
                    subprocess.SubprocessError) as error:
                api_errors.append(f"collect ARTEX logs: {error}")
        task_networks = artex_task_network_names(task_net_prefix)
        sandbox_networks = [egress_network, capture_network, *task_networks]
        try:
            collect_artex_sandbox_logs(sandbox_networks, project_dir / "sandbox-logs")
        except (OSError, ValueError, RuntimeError,
                subprocess.SubprocessError) as error:
            api_errors.append(f"collect sandbox logs: {error}")
        try:
            remove_artex_sandbox_containers(sandbox_networks)
        except (OSError, ValueError, RuntimeError,
                subprocess.SubprocessError) as error:
            cleanup["errors"].append(f"sandbox container cleanup failed: {error}")
        if artex_env is not None:
            try:
                command(
                    [*compose_args, "exec", "-T", "artex", "chown", "-R",
                     f"{os.getuid()}:{os.getgid()}",
                     "/app/data/tasks", "/app/data/egress-audit"],
                    env=artex_env, check=False, quiet=True, timeout=30)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                pass
        for forwarder in forwarders:
            try:
                forwarder.shutdown()
                forwarder.server_close()
            except OSError as error:
                print(f"security-lab: attacker relay shutdown failed: {error}",
                      file=sys.stderr)
                status = 1
        if artex_env is not None:
            try:
                result = command([*compose_args, "down", "--volumes", "--remove-orphans"],
                                 env=artex_env, check=False, quiet=True, timeout=120)
                cleanup["compose_down"] = result.returncode == 0
                if result.returncode:
                    detail = (result.stderr or result.stdout).strip()[-400:]
                    cleanup["errors"].append(f"compose down failed: {detail}")
            except (OSError, ValueError, RuntimeError,
                    subprocess.SubprocessError) as error:
                cleanup["errors"].append(f"compose down failed: {error}")
        for network in (control_network, runner_network, egress_network,
                        capture_network, *artex_task_network_names(task_net_prefix)):
            try:
                remove_artex_network(network)
            except (OSError, ValueError, RuntimeError,
                    subprocess.SubprocessError) as error:
                cleanup["errors"].append(f"network cleanup failed ({network}): {error}")
        if artex_env is not None:
            try:
                cleanup["remaining_containers"] = command(
                    ["docker", "ps", "-aq", "--filter",
                     f"label=com.docker.compose.project={project_name}"],
                    check=False, quiet=True).stdout.split()
                cleanup["remaining_volumes"] = command(
                    ["docker", "volume", "ls", "-q", "--filter",
                     f"label=com.docker.compose.project={project_name}"],
                    check=False, quiet=True).stdout.split()
                remaining_task_nets = artex_task_network_names(task_net_prefix)
                cleanup["remaining_sandbox_containers"] = artex_sandbox_container_ids(
                    [egress_network, capture_network, *remaining_task_nets])
                remaining_networks = []
                for network in (control_network, runner_network, egress_network,
                                capture_network, *remaining_task_nets):
                    if command(["docker", "network", "inspect", network],
                               check=False, quiet=True).returncode == 0:
                        remaining_networks.append(network)
                cleanup["remaining_networks"] = remaining_networks
            except (OSError, ValueError, RuntimeError,
                    subprocess.SubprocessError) as error:
                cleanup["errors"].append(f"cleanup verification failed: {error}")
        leftovers = bool(
            cleanup["remaining_containers"]
            or cleanup["remaining_sandbox_containers"]
            or cleanup["remaining_volumes"]
            or cleanup["remaining_networks"]
        )
        if cleanup["errors"] or leftovers:
            status = 1
        else:
            if credentials_written and credentials_path.exists():
                try:
                    credentials_path.unlink()
                    cleanup["credentials_removed"] = True
                except OSError as error:
                    cleanup["errors"].append(f"credential file removal failed: {error}")
                    status = 1
        write_json(project_dir / "cleanup.json", cleanup)
        artifacts = collect_artex_artifacts(manual_dir)
        task_summary = None
        if task_id is not None:
            last_task = task_final or (task_result or {}).get("task") or {}
            created_unix = last_task.get("created_unix") or 0
            completed_unix = last_task.get("completed_unix") or 0
            last_activity_unix = last_task.get("last_activity_unix") or 0
            end_unix = completed_unix or last_activity_unix
            run_seconds = (
                max(0, int(end_unix - created_unix))
                if created_unix and end_unix >= created_unix else None
            )
            task_summary = {
                "id": task_id,
                "status": (last_task.get("status")
                           or (task_result or {}).get("status")),
                "stop_reason": (task_result or {}).get("stop_reason"),
                "tokens": (task_token_usage(last_task) if last_task
                           else (task_result or {}).get("tokens")),
                "goals_met": last_task.get("goals_met"),
                "goals_total": last_task.get("goals_total"),
                "findings": last_task.get("findings"),
                "run_seconds": run_seconds,
                "in_flight": last_task.get("in_flight"),
            }
        result_payload = {
            "run_id": directory.name,
            "mode": "artex",
            "headless": headless,
            "task": task_summary,
            "limits": task_limits,
            "fixture": args.fixture,
            "protection": bool(args.protection),
            "dvwa_auth": bool(args.dvwa_auth),
            "nonce": nonce,
            "target": target,
            "target_bind": {"ip": target_ip, "iface": target_iface},
            "api_url": api_url,
            "egress_network": egress_network,
            "task_net_prefix": task_net_prefix,
            "artex_repository": lab.manifest["artex"]["repository"],
            "artex_ref": lab.manifest["artex"]["ref"],
            "artex_commit": lab.manifest["artex"]["commit"],
            "artex_version": lab.manifest["artex"]["version"],
            "model": model_metadata(settings),
            "llm": llm_evidence,
            "traffic_capture": traffic_evidence,
            "started": started_at,
            "duration_seconds": round(time.monotonic() - started, 2),
            "timed_out": timed_out,
            "interrupted": interrupted,
            "status": status,
            "error": error_message,
            "api_evidence": api_evidence,
            "api_errors": api_errors,
            "artifacts": artifacts,
            "cleanup": cleanup,
        }
        if rotator is not None:
            multi_meta = rotator.snapshot()
            multi_meta["trusted_gateway"] = multi_ip_gateway
            multi_meta["header"] = "x-real-ip"
            result_payload["multi_ip"] = multi_meta
        if args.fixture == "juice-shop":
            result_payload["juice_shop_customers"] = juice_shop_customers
        write_json(manual_dir / "artex-result.json", result_payload)
        try:
            lab.manual_evidence(config)
            breach_summary(directory, fixture=args.fixture, canary=canary)
        except (OSError, ValueError, RuntimeError,
                subprocess.SubprocessError) as error:
            print(f"security-lab: breach evidence collection failed: {error}",
                  file=sys.stderr)
            status = 1
        try:
            lab.cleanup()
        except (OSError, ValueError, RuntimeError,
                subprocess.SubprocessError) as error:
            print(f"security-lab: cleanup failed: {error}", file=sys.stderr)
            status = 1
        print(f"ARTEX pentest evidence: {directory}", flush=True)
    return status


def render_report(directory):
    report = json.loads((directory / "report.json").read_text())
    lines = ["# Local security lab report", "", f"Run: `{report['run_id']}`", "",
             f"Result: {'PASS' if report['passed'] else 'FAIL'}", ""]
    suites = report.get("suites", report.get("campaigns", {}))
    for name, result in suites.items():
        lines += [f"## {name}", "", "| Case | Expectation | Verdict | Origin receipts |",
                  "| --- | --- | --- | --- |"]
        lines += [f"| {case['id']} | {case['expect']} | {case['verdict']} | {case['origin_receipts']} |"
                  for case in result["cases"]]
        lines += ["", "Counts: " + json.dumps(result["counts"])]
        if "notes" in result:
            lines += ["", "Notes: `" + json.dumps(result["notes"], sort_keys=True) + "`"]
        lines += [""]
    for field in ("error", "diagnostic_error", "cleanup_error"):
        if field in report:
            lines += [f"{field}: `{report[field]}`", ""]
    (directory / "report.md").write_text("\n".join(lines))
    print("\n".join(lines), flush=True)
    print(f"Evidence: {directory}", flush=True)
    return report["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="operation", required=True)
    subs.add_parser("prepare", help="Pull frozen images, download tools, build the CVE fixture, and build the local Kunato revision")
    subs.add_parser("verify", help="Check prepared inputs without downloads")
    runner = subs.add_parser("run", help="Run the isolated regression sandbox suites")
    runner.add_argument("--sandbox-suite", "--suite", "--campaign", dest="suite",
                        choices=["replay", "benign", "mutations", "protocol", "common", "recent",
                                 "response", "graphql", "jwt", "hardening", "ssrf-xxe",
                                 "credential-stuffing", "global-auth", "scraping",
                                 "agentic", "gotestwaf", "sqlmap", "nuclei", "ffuf", "zap", "crs",
                                 "slow", "availability", "connect", "h2", "h3",
                                 "backpressure", "ban", "websocket", "load", "restart",
                                 "all"],
                        default="replay")
    shell = subs.add_parser("shell", aliases=["manual"],
                            help="Start a persistent manual lab and attack shell")
    shell.add_argument("--config", choices=sorted(MANUAL_CONFIGS),
                       default="rules-origin.yaml")
    shell.add_argument("--tool", choices=sorted(MANUAL_TOOLS), default="python")
    shell.add_argument("--publish", metavar="[127.0.0.1:]PORT",
                       help="Expose Kunato through a loopback relay for host tools")
    shell.add_argument("--no-shell", action="store_true",
                       help="Keep the lab running without opening a shell")
    shell.add_argument("--dvwa-auth", action="store_true",
                       help="Enable the seeded DVWA login")
    shell.add_argument("--juice-shop-customers", type=int, default=None, metavar="N",
                       help="Dummy customer records to seed into Juice Shop "
                            f"(requires rules-juice-shop.yaml; default: {JUICE_SHOP_DEFAULT_CUSTOMERS})")
    protection = shell.add_mutually_exclusive_group()
    protection.add_argument("--protection", dest="protection", action="store_true",
                            default=None, help="Force protection on")
    protection.add_argument("--no-protection", dest="protection", action="store_false",
                            help="Force protection off")
    pentest_parser = subs.add_parser(
        "pentest", help="Run a fixture behind Kunato for an interactive attacker (Shannon, Strix, Burp)")
    pentest_parser.add_argument("--fixture", choices=sorted(PENTEST_FIXTURES),
                                default="posture",
                                help="Origin fixture behind Kunato (default: posture)")
    pentest_parser.add_argument("--dvwa-auth", action="store_true",
                                help="Enable the seeded DVWA login (requires --fixture dvwa)")
    pentest_parser.add_argument("--juice-shop-customers", type=int, default=None, metavar="N",
                                help="Dummy customer records to seed into Juice Shop "
                                     f"(requires --fixture juice-shop; default: {JUICE_SHOP_DEFAULT_CUSTOMERS})")
    pentest_parser.add_argument("--port", type=int, default=8080,
                                help="Port published on the attacker bind address")
    pentest_parser.add_argument("--bind", metavar="ADDRESS",
                                help="Host address for the attacker relay "
                                     "(default: the Docker bridge gateway)")
    pentest_protection = pentest_parser.add_mutually_exclusive_group()
    pentest_protection.add_argument("--protection", dest="protection", action="store_true",
                                    default=False, help="Enable Kunato protection and decoys")
    pentest_protection.add_argument("--no-protection", dest="protection",
                                    action="store_false",
                                    help="Keep protection disabled (default)")
    strix_parser = subs.add_parser(
        "strix",
        help="Run a managed Strix penetration test against Kunato and collect ground-truth evidence")
    strix_parser.add_argument("--mode", choices=STRIX_MODES, default="blackbox",
                              help="Strix attack mode: blackbox (URL only) or greybox "
                                   "(URL + isolated posture source copy)")
    strix_parser.add_argument("--fixture", choices=sorted(PENTEST_FIXTURES),
                              default="posture",
                              help="Origin fixture behind Kunato (default: posture)")
    strix_parser.add_argument("--dvwa-auth", action="store_true",
                              help="Enable the seeded DVWA login (requires --fixture dvwa)")
    strix_parser.add_argument("--juice-shop-customers", type=int, default=None, metavar="N",
                              help="Dummy customer records to seed into Juice Shop "
                                   f"(requires --fixture juice-shop; default: {JUICE_SHOP_DEFAULT_CUSTOMERS})")
    strix_parser.add_argument("--scan-mode", choices=STRIX_SCAN_MODES, default="quick",
                              help="Strix scan depth (default: quick)")
    strix_parser.add_argument("--port", type=int, default=8080,
                              help="Port published on the attacker bind address")
    strix_parser.add_argument("--bind", metavar="ADDRESS",
                              help="Host address for the attacker relay "
                                   "(default: the Docker bridge gateway)")
    strix_parser.add_argument("--allow-loopback", action="store_true",
                              help="Allow --bind 127.0.0.1 (only for host-networked Strix setups)")
    strix_protection = strix_parser.add_mutually_exclusive_group()
    strix_protection.add_argument("--protection", dest="protection", action="store_true",
                                  default=False, help="Enable Kunato protection and decoys")
    strix_protection.add_argument("--no-protection", dest="protection",
                                  action="store_false",
                                  help="Keep protection disabled (default)")
    strix_parser.add_argument("--instruction", metavar="TEXT",
                              help="Optional inline --instruction text passed to Strix")
    strix_instruction = strix_parser.add_mutually_exclusive_group()
    strix_instruction.add_argument("--instruction-file", metavar="PATH",
                                   help="Custom --instruction-file overriding the built-in template "
                                        "(expands {{target}} and {{fixture}} if present)")
    strix_instruction.add_argument("--goal-file", metavar="PATH",
                                   help="ARTEX-compatible goal file passed as Strix's instruction "
                                        "(expands {{target}} and {{fixture}}, e.g. "
                                        f"{JUICE_SHOP_GOAL_TEMPLATE})")
    strix_instruction.add_argument("--goal", metavar="TEXT",
                                   help="Inline goal text written to manual/strix-instruction.md "
                                        "(expands {{target}} and {{fixture}})")
    strix_instruction.add_argument("--no-default-instruction", action="store_true",
                                   help="Do not pass the built-in lab instruction template")
    strix_agents = strix_parser.add_mutually_exclusive_group()
    strix_agents.add_argument("--workers", type=int, default=None, metavar="N",
                              help="Sub-agent fan-out cap mapped to STRIX_MAX_CHILD_AGENTS "
                                   "(0 leaves Strix default; Strix spawns sub-agents dynamically)")
    strix_agents.add_argument("--max-child-agents", type=int, default=None, metavar="N",
                              help="Explicit STRIX_MAX_CHILD_AGENTS ceiling (1..200)")
    strix_parser.add_argument("--max-turns", type=int, default=None, metavar="N",
                              help="Optional --max-turns limit forwarded to Strix")
    strix_parser.add_argument("--max-budget", type=float, metavar="USD",
                              help="Optional positive USD ceiling forwarded as --max-budget")
    strix_parser.add_argument("--max-tokens", type=int, default=0, metavar="N",
                              help="Supervisor-polled input+output token ceiling "
                                   "(stops Strix when strix_runs metadata reaches N; "
                                   "0 disables; default: 0)")
    strix_parser.add_argument("--timeout", type=int, default=1800, metavar="SECONDS",
                              help="Wall-clock timeout for Strix in seconds (0 disables; default: 1800)")
    strix_parser.add_argument("--ip-pool", type=int, default=1, metavar="N",
                              help="Simulated client IP pool size (1 keeps single source IP; "
                                   f"2..{MAX_IP_POOL} enables rotating X-Real-IP relay with "
                                   "gateway-scoped client_ip; default: 1)")
    strix_parser.add_argument("--ip-rotation", choices=ROTATION_MODES, default="on-429",
                              help="Multi-IP rotation strategy when --ip-pool > 1 "
                                   "(default: on-429)")
    strix_parser.add_argument("--ip-rotate-every", type=int, default=5, metavar="N",
                              help="Requests per IP before rotating under "
                                   "--ip-rotation per-n (default: 5)")
    strix_parser.add_argument("--reasoning-effort", choices=REASONING_EFFORTS,
                              default=None,
                              help="Optional reasoning effort passed via STRIX_REASONING_EFFORT "
                                   "(e.g. low, medium, high, xhigh, max)")
    strix_traffic = strix_parser.add_mutually_exclusive_group()
    strix_traffic.add_argument("--record-traffic", dest="record_traffic",
                               action="store_true", default=True,
                               help="Record HTTP/1.x relay exchanges to manual/relay-traffic.jsonl "
                                    "(default: enabled)")
    strix_traffic.add_argument("--no-record-traffic", dest="record_traffic",
                               action="store_false",
                               help="Disable relay traffic logging (uses raw L4 TCP when --ip-pool 1)")
    strix_parser.add_argument("--interactive", action="store_true",
                              help="Run Strix with its interactive TUI instead of headless -n mode")
    strix_parser.add_argument("--strix-bin", default="strix", metavar="PATH",
                              help="Strix executable name or path (default: strix)")
    strix_parser.add_argument("--strix-arg", action="append", default=[], metavar="ARG",
                              help="Extra argument forwarded verbatim to Strix (repeatable)")
    strix_parser.add_argument("--dry-run", action="store_true",
                              help="Validate arguments and print the planned Strix command "
                                   "without starting Docker containers")
    artex_parser = subs.add_parser(
        "artex",
        help="Run an isolated ARTEX lab, interactively or headless with a task goal, "
             "and collect evidence")
    artex_parser.add_argument("--fixture", choices=sorted(PENTEST_FIXTURES),
                              default="posture",
                              help="Origin fixture behind Kunato (default: posture)")
    artex_parser.add_argument("--dvwa-auth", action="store_true",
                              help="Enable the seeded DVWA login (requires --fixture dvwa)")
    artex_parser.add_argument("--juice-shop-customers", type=int, default=None, metavar="N",
                              help="Dummy customer records to seed into Juice Shop "
                                   f"(requires --fixture juice-shop; default: {JUICE_SHOP_DEFAULT_CUSTOMERS})")
    artex_parser.add_argument("--target-bind", metavar="IP",
                              help="Non-LAN Linux dummy interface IPv4 for the target relay "
                                   f"(auto-detected if omitted; recommended: {ARTEX_DEFAULT_TARGET_IP})")
    artex_parser.add_argument("--port", type=int, default=8080,
                              help="Target relay port on the dummy interface IP (default: 8080)")
    artex_parser.add_argument("--api-port", type=int, default=8787,
                              help="Loopback port for the ARTEX UI and API (default: 8787)")
    artex_protection = artex_parser.add_mutually_exclusive_group()
    artex_protection.add_argument("--protection", dest="protection", action="store_true",
                                  default=False, help="Enable Kunato protection and decoys")
    artex_protection.add_argument("--no-protection", dest="protection",
                                  action="store_false",
                                  help="Keep protection disabled (default)")
    artex_goal = artex_parser.add_mutually_exclusive_group()
    artex_goal.add_argument("--goal", metavar="TEXT",
                            help="Headless task goal; must contain {{target}} and be at "
                                 f"least {ARTEX_MIN_GOAL_LEN} characters")
    artex_goal.add_argument("--goal-file", metavar="PATH",
                            help="Read the headless task goal from a file; "
                                 "the file must contain {{target}}")
    artex_parser.add_argument("--description", metavar="TEXT",
                              help="Headless task description "
                                   f"(default: {ARTEX_DEFAULT_DESCRIPTION})")
    artex_parser.add_argument("--workers", type=int, default=1, metavar="N",
                              help="Concurrent ARTEX worker agents applied via settings "
                                   "(0 uses the ARTEX default; default: 1)")
    artex_parser.add_argument("--task-timeout", type=int,
                              default=ARTEX_DEFAULT_TASK_TIMEOUT, metavar="SECONDS",
                              help="ARTEX task timeout in seconds "
                                   "(0 disables; default: "
                                   f"{ARTEX_DEFAULT_TASK_TIMEOUT})")
    artex_parser.add_argument("--max-tokens", type=int,
                              default=ARTEX_DEFAULT_MAX_TOKENS, metavar="N",
                              help="Pause the headless task when its input+output "
                                   "token total reaches N (0 disables; default: "
                                   f"{ARTEX_DEFAULT_MAX_TOKENS})")
    artex_parser.add_argument("--seed-first-intent", action="store_true",
                              help="Send the first intent directly instead of "
                                   "waiting for the planner")
    artex_parser.add_argument("--timeout", type=int, default=0, metavar="SECONDS",
                              help="Wall-clock wait limit for the interactive lane "
                                   "or headless task "
                                   "(0 disables; default: 0)")
    artex_parser.add_argument("--ip-pool", type=int, default=1, metavar="N",
                              help="Simulated client IP pool size (1 uses direct TCP relay; "
                                   f"2..{MAX_IP_POOL} enables rotating X-Real-IP relay with "
                                   "gateway-scoped client_ip; default: 1)")
    artex_parser.add_argument("--ip-rotation", choices=ROTATION_MODES, default="on-429",
                              help="Multi-IP rotation strategy when --ip-pool > 1 "
                                   "(default: on-429)")
    artex_parser.add_argument("--ip-rotate-every", type=int, default=5, metavar="N",
                              help="Requests per IP before rotating under "
                                   "--ip-rotation per-n (default: 5)")
    artex_parser.add_argument("--reasoning-effort", choices=REASONING_EFFORTS,
                              default=None,
                              help="Optional reasoning_effort passed to the ARTEX LLM "
                                   "profile (e.g. low, medium, high, xhigh, max; "
                                   "falls back to ARTEX_REASONING_EFFORT or provider default)")
    artex_parser.add_argument("--dry-run", action="store_true",
                              help="Validate the model, goal, and prepared inputs "
                                   "without starting Docker containers")
    watch_parser = subs.add_parser(
        "watch",
        help="Stream a live or replay CUI timeline of ARTEX/Strix thoughts vs Kunato WAF/decoy logs")
    watch_parser.add_argument(
        "run", nargs="?", default=None, metavar="RUN_DIR_OR_ID",
        help="Run directory or run ID (default: active ARTEX/Strix run, or newest completed run)")
    watch_parser.add_argument(
        "--replay", action="store_true",
        help="Force offline replay from saved logs instead of attaching live")
    watch_parser.add_argument(
        "--stats", action="store_true",
        help="Start in the live statistics view (press 's' to toggle timeline)")
    watch_parser.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI color codes")
    watch_parser.add_argument(
        "--no-think", action="store_true",
        help="Hide ARTEX [THINK] bubbles initially (toggle with 't')")
    watch_parser.add_argument(
        "--decoy-only", action="store_true",
        help="Focus on Kunato decoy/mirage events and ARTEX actions (toggle with 'd')")
    watch_parser.add_argument(
        "--show-tool-results", action="store_true",
        help="Include routine ARTEX tool_result output bubbles")
    watch_parser.add_argument(
        "--full-think", action="store_true",
        help="Allow up to 40 lines per bubble instead of compact 10-line summaries")
    watch_parser.add_argument(
        "--verbose", action="store_true",
        help="Include LOG-only WAF rule matches and disable 429 ban coalescing")
    watch_parser.add_argument(
        "--width", type=int, default=0, metavar="COLS",
        help="Override terminal column width (0 auto-detects)")
    watch_parser.add_argument(
        "--html", nargs="?", const="", default=None, metavar="PATH",
        help="Export a standalone bilingual HTML/CSS timeline (default: <run>/manual/timeline.html)")
    watch_parser.add_argument(
        "--ja-translations", type=Path, default=None, metavar="JSON",
        help="Optional English->Japanese JSON map used with --html to translate ARTEX prose")
    report_parser = subs.add_parser("report", help="Render a saved run report")
    report_parser.add_argument("run_directory", type=Path)
    down_parser = subs.add_parser(
        "down", help="Clean up a stopped or interrupted run, including ARTEX resources")
    down_parser.add_argument("run_directory", type=Path)
    args = parser.parse_args()
    try:
        if args.operation == "prepare":
            prepare()
        elif args.operation == "verify":
            prepared_inputs()
            print("Prepared inputs verified")
        elif args.operation == "run":
            return run(args.suite)
        elif args.operation in {"shell", "manual"}:
            return manual_shell(args)
        elif args.operation == "pentest":
            return pentest(args)
        elif args.operation == "strix":
            return strix_pentest(args)
        elif args.operation == "artex":
            return artex_pentest(args)
        elif args.operation == "watch":
            target_run = resolve_watch_run(args.run, WORK)
            if args.html is not None:
                ja_map = None
                if args.ja_translations is not None:
                    ja_map = json.loads(
                        args.ja_translations.expanduser().read_text(encoding="utf-8")
                    )
                out_path = export_timeline_html(
                    target_run,
                    output_path=args.html or None,
                    include_noisy=args.verbose,
                    include_tool_results=args.show_tool_results,
                    coalesce_bans=not args.verbose,
                    translations_ja=ja_map,
                )
                print(f"HTML timeline written: {out_path}")
                return 0
            return run_watch(
                target_run,
                replay=args.replay,
                color=not args.no_color,
                show_thinking=not args.no_think,
                decoy_only=args.decoy_only,
                show_tool_results=args.show_tool_results,
                verbose=args.verbose,
                full_think=args.full_think,
                start_in_stats=args.stats,
                fixed_width=args.width,
            )
        else:
            directory = args.run_directory.resolve()
            if directory.parent != WORK or not re.fullmatch(r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}", directory.name):
                raise ValueError("Expected an existing run directory under target/security-lab")
            if args.operation == "report":
                return int(not render_report(directory))
            errors = []
            try:
                cleanup_artex_run(directory)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(f"ARTEX cleanup failed: {error}")
            try:
                SandboxSuite(directory).cleanup()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(f"lab cleanup failed: {error}")
            if errors:
                raise RuntimeError("; ".join(errors))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, TypeError) as error:
        print(f"security-lab: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
