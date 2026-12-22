"""Regressions for the ARTEX lab lane."""

import argparse
import contextlib
import copy
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller
from artex_lab import (ArtexAPI, ArtexError, model_metadata, strix_model_settings,
                       task_token_usage)
from controller import (
    artex_compose_environment,
    artex_pentest,
    cleanup_artex_run,
    collect_artex_artifacts,
    detect_canary_in_artex_output,
    ensure_artex_lab_slot,
    extract_artex_source,
    load_artex_goal_inputs,
    render_artex_goal_inputs,
    validate_artex_compose,
    validate_artex_lock,
)


def add_file(bundle, name, content):
    info = tarfile.TarInfo(name)
    data = content.encode()
    info.size = len(data)
    info.mode = 0o644
    bundle.addfile(info, io.BytesIO(data))


def source_archive(path):
    with tarfile.open(path, "w:gz") as bundle:
        add_file(bundle, "ARTEX-0.3.42/docker-compose.yml", "services: {}\n")
        add_file(bundle, "ARTEX-0.3.42/LICENSE", "license\n")
        add_file(bundle, "ARTEX-0.3.42/skills/demo/SKILL.md", "# Demo\n")


def isolate_rendered(api_port=18787, proxy_port=18788):
    sandbox_network = "kunato-artex-test-sandbox"
    sandbox_subnet = "172.28.0.0/24"
    sandbox_gateway = "172.28.0.1"
    sandbox_proxy_port = 18001
    environment = {
        "ARTEX_SANDBOX_TRANSPARENT": "false",
        "ARTEX_SANDBOX_MODE": "docker",
        "ARTEX_SANDBOX_NETWORK": sandbox_network,
        "ARTEX_SANDBOX_IMAGE": "sandbox-id",
        "ARTEX_SANDBOX_PROXY_URL": f"http://{sandbox_gateway}:{sandbox_proxy_port}",
        "ARTEX_PROXY_BLOCK_PRIVATE": "false",
        "OPENAI_API_KEY": "",
        "ANTHROPIC_API_KEY": "",
        "GEMINI_API_KEY": "",
        "ARTEX_LLM_PROVIDER": "",
        "ARTEX_LLM_MODEL": "",
        "ARTEX_LLM_BASE_URL": "",
        "ARTEX_LLM_PROXY": "",
    }
    rendered = {
        "services": {
            "artex": {
                "image": "artex-id",
                "restart": "no",
                "networks": {"artex-internal": {}},
                "ports": [
                    {"mode": "ingress", "host_ip": "127.0.0.1", "target": 8787,
                     "published": str(api_port), "protocol": "tcp"},
                    {"mode": "ingress", "host_ip": "127.0.0.1", "target": 8788,
                     "published": str(proxy_port), "protocol": "tcp"},
                ],
                "environment": environment,
            },
            "postgres": {
                "image": "postgres-id",
                "restart": "no",
                "networks": {"artex-internal": {}},
            },
            "postgres-roles": {
                "image": "postgres-id",
                "restart": "no",
                "networks": {"artex-internal": {}},
            },
            "docker-socket-proxy": {
                "image": "artex-id",
                "restart": "no",
                "networks": {"artex-internal": {}},
            },
            "artex-perms": {
                "image": "artex-id",
                "restart": "no",
                "network_mode": "none",
            },
        },
        "networks": {"artex-internal": {"name": "kunato-artex-test-control"}},
    }
    kwargs = {
        "image_id": "artex-id",
        "postgres_image_id": "postgres-id",
        "sandbox_image_id": "sandbox-id",
        "control_network": "kunato-artex-test-control",
        "sandbox_network": sandbox_network,
        "sandbox_gateway": sandbox_gateway,
        "sandbox_proxy_port": sandbox_proxy_port,
        "api_port": api_port,
        "proxy_port": proxy_port,
    }
    return rendered, kwargs


class ArtexPinAndModelTests(unittest.TestCase):
    def test_repository_lock_and_source_extraction(self):
        lock = json.loads((controller.LAB / "artifacts.lock.json").read_text())
        self.assertRegex(validate_artex_lock(lock)["version"], r"^v[0-9]+\.[0-9]+\.[0-9]+$")
        changed = copy.deepcopy(lock)
        changed["artex"]["source_url"] = (
            "https://github.com/example/ARTEX/archive/refs/tags/v0.3.42.tar.gz")
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)
        changed = copy.deepcopy(lock)
        del changed["images"]["artex_sandbox"]
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "artex.tar.gz"
            source_archive(archive)
            destination = root / "prepared"
            extract_artex_source(archive, "v0.3.42", destination)
            self.assertTrue((destination / "docker-compose.yml").is_file())
            self.assertTrue((destination / "LICENSE").is_file())
            self.assertEqual(
                (destination / "skills/demo/SKILL.md").read_text(), "# Demo\n")

    def test_source_extraction_rejects_links_and_parent_paths(self):
        for kind in ("link", "parent"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "artex.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    for name, content in (
                        ("ARTEX-0.3.42/docker-compose.yml", "services: {}\n"),
                        ("ARTEX-0.3.42/LICENSE", "license\n"),
                    ):
                        add_file(bundle, name, content)
                    if kind == "link":
                        info = tarfile.TarInfo("ARTEX-0.3.42/skills/link")
                        info.type = tarfile.SYMTYPE
                        info.linkname = "../../etc/passwd"
                        bundle.addfile(info)
                    else:
                        add_file(bundle, "ARTEX-0.3.42/skills/../escape", "x")
                with self.assertRaises(ValueError):
                    extract_artex_source(archive, "v0.3.42", root / "prepared")

    def test_strix_model_settings_use_config_and_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            config = home / ".strix" / "cli-config.json"
            config.parent.mkdir()
            config.write_text(json.dumps({"env": {
                "STRIX_LLM": "openai/deepseek-v4.1-flash",
                "LLM_API_KEY": "config-key",
                "LLM_API_BASE": "https://opencode.ai/inference/go/openai/v1",
                "LLM_EXTRA_HEADERS": json.dumps({
                    "x-opencode-session": "old-session",
                    "User-Agent": "kunato-strix-lab/1.0",
                }),
            }}))
            settings = strix_model_settings(env={"STRIX_LLM": "openai/other-model"},
                                             home=home)
            self.assertEqual(settings["provider"], "openai")
            self.assertEqual(settings["format"], "openai")
            self.assertEqual(settings["model"], "other-model")
            self.assertEqual(settings["api_key"], "config-key")
            self.assertEqual(
                settings["base_url"], "https://opencode.ai/inference/go/openai/v1")
            self.assertEqual(settings["session_header_key"], "x-opencode-session")
            self.assertNotIn("api_key", model_metadata(settings))

    def test_strix_model_settings_reject_missing_or_invalid_values(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            with self.assertRaises(ArtexError):
                strix_model_settings(env={"STRIX_LLM": "openai/m"}, home=home)
            with self.assertRaises(ArtexError):
                strix_model_settings(
                    env={"STRIX_LLM": "openrouter/m", "LLM_API_KEY": "k"}, home=home)
            with self.assertRaises(ArtexError):
                strix_model_settings(
                    env={"STRIX_LLM": "openai/m", "LLM_API_KEY": "k",
                         "LLM_EXTRA_HEADERS": "["}, home=home)


class ArtexComposeTests(unittest.TestCase):
    def test_environment_strips_host_secrets_and_sets_isolation(self):
        manifest = {
            "images": {
                "artex": {"id": "artex-id"},
                "artex_sandbox": {"id": "sandbox-id"},
                "postgres": {"id": "postgres-id"},
            },
            "artex": {"version": "v0.3.42"},
        }
        environment = artex_compose_environment(
            base_env={
                "PATH": "/bin",
                "HOME": "/home/tester",
                "STRIX_LLM": "openai/model",
                "LLM_API_KEY": "secret",
                "LLM_EXTRA_HEADERS": "{}",
                "OPENAI_API_KEY": "secret",
                "ANTHROPIC_API_KEY": "secret",
                "ARTEX_LLM_MODEL": "bad",
                "ARTEX_SANDBOX_IMAGE": "bad",
                "KUNATO_ARTEX_IMAGE": "bad",
                "COMPOSE_PROJECT_NAME": "bad",
                "IMAGE": "bad",
            },
            manifest=manifest,
            data_dir=Path("/tmp/artex-data"),
            sandbox_network="sandbox-net",
            sandbox_subnet="172.28.0.0/24",
            sandbox_gateway="172.28.0.1",
            control_network="control-net",
            sandbox_proxy_port=18001,
            api_port=18787,
            proxy_port=18788,
            run_secrets={
                "postgres_password": "db-password",
                "pg_app_password": "app-password",
                "docker_proxy_token": "docker-token",
                "gateway_token": "gateway-token",
            },
        )
        for name in ("PATH", "HOME"):
            self.assertIn(name, environment)
        for name in ("STRIX_LLM", "LLM_API_KEY", "LLM_EXTRA_HEADERS",
                     "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_LLM_MODEL",
                     "COMPOSE_PROJECT_NAME", "IMAGE"):
            self.assertNotIn(name, environment)
        self.assertEqual(environment["ARTEX_SANDBOX_IMAGE"], "sandbox-id")
        self.assertEqual(environment["KUNATO_ARTEX_IMAGE"], "artex-id")
        self.assertEqual(environment["KUNATO_ARTEX_POSTGRES_IMAGE"], "postgres-id")
        self.assertEqual(environment["ARTEX_SANDBOX_NETWORK"], "sandbox-net")
        self.assertEqual(environment["ARTEX_SANDBOX_PROXY_URL"],
                         "http://172.28.0.1:18001")
        self.assertEqual(environment["ARTEX_SANDBOX_TRANSPARENT"], "false")
        self.assertEqual(environment["POSTGRES_PASSWORD"], "db-password")
        self.assertEqual(environment["ARTEX_RUN_AS"],
                         f"{os.getuid()}:{os.getgid()}")

    def test_compose_validator_accepts_the_isolated_layout(self):
        rendered, kwargs = isolate_rendered()
        validate_artex_compose(rendered, **kwargs)

    def test_compose_validator_rejects_weakened_isolation(self):
        rendered, kwargs = isolate_rendered()
        mutations = []
        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["ports"][0]["host_ip"] = "0.0.0.0"
        mutations.append(changed)
        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["networks"]["artex-sandbox"] = {}
        mutations.append(changed)
        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["environment"]["OPENAI_API_KEY"] = "secret"
        mutations.append(changed)
        changed = copy.deepcopy(rendered)
        changed["services"]["artex-gateway"] = {}
        mutations.append(changed)
        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["restart"] = "always"
        mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=id(changed)), self.assertRaises(ValueError):
                validate_artex_compose(changed, **kwargs)


class ArtexEvidenceTests(unittest.TestCase):
    def test_collects_artifacts_and_finds_canary(self):
        with tempfile.TemporaryDirectory() as directory:
            manual = Path(directory) / "manual"
            artex = manual / "artex"
            api = artex / "api"
            logs = artex / "logs"
            sandbox = artex / "sandbox-logs"
            for path in (api, logs, sandbox):
                path.mkdir(parents=True)
            (api / "tasks.json").write_text(json.dumps([{"id": "1"}, {"id": "2"}]))
            (api / "task-1-report.md").write_text("No finding\n")
            (api / "task-1-findings.json").write_text(json.dumps([{"id": 1}]))
            (api / "traffic.json").write_text(json.dumps({"count": 2, "exchanges": []}))
            (logs / "artex.log").write_text("service log\n")
            (sandbox / "sandbox.log").write_text("canary CANARY-deadbeef\n")
            artifacts = collect_artex_artifacts(manual)
            self.assertEqual(artifacts["directory"], "artex")
            self.assertEqual(artifacts["tasks"], 2)
            self.assertEqual(artifacts["findings"], 1)
            self.assertEqual(artifacts["traffic"], 2)
            self.assertEqual(artifacts["logs"], ["artex/logs/artex.log"])
            self.assertEqual(artifacts["sandbox_logs"],
                             ["artex/sandbox-logs/sandbox.log"])
            self.assertEqual(artifacts["task_reports"],
                             ["artex/api/task-1-report.md"])
            self.assertEqual(detect_canary_in_artex_output(manual, "CANARY-deadbeef"),
                             ["artex/sandbox-logs/sandbox.log"])

    def test_breach_summary_includes_artex_canary(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261220T120000-abcdef12"
            manual = run / "manual"
            api = manual / "artex" / "api"
            api.mkdir(parents=True)
            (manual / "attempt.json").write_text(json.dumps({"nonce": "deadbeef"}))
            (manual / "dvwa.log").write_text(
                '172.20.0.2 - - [20/Dec/2026:02:00:00 +0000] '
                '"GET /login.php HTTP/1.1" 200 123\n')
            (manual / "kunato.log").write_text("")
            (manual / "artex-result.json").write_text(json.dumps({
                "artex_version": "v0.3.42",
                "protection": True,
                "target": "http://172.28.0.1:8080",
                "api_url": "http://127.0.0.1:8787",
                "duration_seconds": 12.5,
                "model": {"provider": "openai", "model": "deepseek-v4.1-flash"},
            }))
            (api / "tasks.json").write_text(json.dumps([{"id": "1"}]))
            (api / "task-1-report.md").write_text("Found CANARY-deadbeef\n")
            with contextlib.redirect_stdout(io.StringIO()):
                summary = controller.breach_summary(run, fixture="dvwa")
            self.assertTrue(summary["canary_checked"])
            self.assertTrue(summary["canary_leaked"])
            self.assertEqual(summary["canary_matches"],
                             ["artex/api/task-1-report.md"])
            self.assertEqual(summary["artex"]["artifacts"]["tasks"], 1)
            markdown = (manual / "breach.md").read_text()
            self.assertIn("## ARTEX run", markdown)
            self.assertIn("deepseek-v4.1-flash", markdown)

    def test_breach_summary_includes_headless_task_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261222T212555-e11d87d4"
            manual = run / "manual"
            api = manual / "artex" / "api"
            api.mkdir(parents=True)
            (manual / "artex-result.json").write_text(json.dumps({
                "artex_version": "v0.3.42",
                "protection": True,
                "target": "http://172.26.0.1:8080",
                "api_url": "http://127.0.0.1:8787",
                "duration_seconds": 12.5,
                "model": {"provider": "openai", "model": "deepseek-v4.1-flash"},
                "headless": True,
                "task": {
                    "id": "7",
                    "status": "paused",
                    "tokens": {
                        "input_tokens": 100,
                        "output_tokens": 20,
                        "cache_read_tokens": 50,
                        "cache_write_tokens": 0,
                        "counted": 120,
                    },
                },
                "limits": {
                    "task_timeout_seconds": 600,
                    "max_tokens": 5000000,
                    "token_budget_reached": True,
                },
            }))
            (api / "tasks.json").write_text(json.dumps([{"id": "7"}]))
            with contextlib.redirect_stdout(io.StringIO()):
                controller.breach_summary(run, fixture="dvwa")
            markdown = (manual / "breach.md").read_text()
            self.assertIn("- Mode: headless", markdown)
            self.assertIn("- Task: `#7` status `paused`", markdown)
            self.assertIn("- Task tokens (input+output): `120`", markdown)
            self.assertIn("- Token budget: `5000000`", markdown)
            self.assertIn("- The token budget was reached", markdown)


class FakeArtexServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.requests = []
        self.initialized = False
        self.tasks = [{"id": "1", "status": "done"}]
        self.profile = None
        self.report = b"# Report\n"
        self.findings = [{"id": 1}]
        self.traffic_capture = False


class FakeArtexHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def read_json(self):
        length = int(self.headers.get("Content-Length") or "0")
        return json.loads(self.rfile.read(length) or b"{}")

    def respond_json(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def respond_bytes(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "text/markdown")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        self.server.requests.append({"method": "GET", "path": path})
        if path == "/api/health":
            self.respond_json(200, {"ok": True})
        elif path == "/api/auth/status":
            self.respond_json(200, {"initialized": self.server.initialized})
        elif path == "/api/llm":
            self.respond_json(200, {
                "configured": True, "provider": "openai",
                "model": "deepseek-v4.1-flash",
                "base_url": "https://opencode.ai/inference/go/openai/v1",
                "key_set": True,
            })
        elif path == "/api/llm/profiles":
            self.respond_json(200, {"profiles": []})
        elif path == "/api/version":
            self.respond_json(200, {"version": "v0.3.42"})
        elif path == "/api/tasks":
            self.respond_json(200, {"tasks": self.server.tasks, "has_more": False})
        elif path == "/api/tasks/1":
            self.respond_json(200, self.server.tasks[0])
        elif path == "/api/tasks/1/files":
            self.respond_json(200, {"path": "", "entries": []})
        elif path == "/api/exploration/findings":
            self.respond_json(200, self.server.findings)
        elif path == "/api/report":
            self.respond_bytes(200, self.server.report)
        elif path == "/api/traffic":
            self.respond_json(200, {
                "enabled": self.server.traffic_capture,
                "count": 1 if self.server.traffic_capture else 0,
                "exchanges": [{"id": "exchange-1"}] if self.server.traffic_capture else [],
            })
        elif path == "/api/traffic/hosts":
            self.respond_json(200, {"hosts": []})
        else:
            self.respond_json(404, {"error": "not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self.read_json()
        self.server.requests.append(
            {"method": "POST", "path": path, "body": body})
        if path == "/api/auth/init":
            if body.get("password") != "test-password":
                self.respond_json(400, {"error": "password"})
                return
            self.server.initialized = True
            self.respond_json(200, {"token": "token-1"})
        elif path == "/api/llm/profiles":
            self.server.profile = body
            self.respond_json(200, {"id": 7})
        elif path == "/api/llm/profiles/active":
            self.respond_json(200, {"ok": True})
        elif path == "/api/tasks":
            self.respond_json(201, {"id": "2", "status": "running"})
        elif path.startswith("/api/tasks/") and path.endswith("/control"):
            task_id = path.split("/")[3]
            for task in self.server.tasks:
                if str(task.get("id")) == task_id:
                    task["status"] = "paused"
                    self.respond_json(
                        200, {"id": task_id, "status": "paused", "paused": True})
                    break
            else:
                self.respond_json(404, {"error": "not found"})
        elif path == "/api/tasks/control/batch":
            self.respond_json(200, {"items": []})
        else:
            self.respond_json(404, {"error": "not found"})

    def do_PUT(self):
        path = urlsplit(self.path).path
        body = self.read_json()
        self.server.requests.append(
            {"method": "PUT", "path": path, "body": body})
        if path == "/api/settings":
            self.server.traffic_capture = bool(body.get("traffic_capture"))
            self.respond_json(200, {"traffic_capture": self.server.traffic_capture})
        else:
            self.respond_json(404, {"error": "not found"})


class ArtexAPITests(unittest.TestCase):
    def setUp(self):
        self.server = FakeArtexServer(("127.0.0.1", 0), FakeArtexHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api = ArtexAPI(
            f"http://127.0.0.1:{self.server.server_address[1]}", timeout=5)

    def test_bootstrap_profile_task_and_evidence(self):
        settings = {
            "strix_llm": "openai/deepseek-v4.1-flash",
            "provider": "openai",
            "format": "openai",
            "model": "deepseek-v4.1-flash",
            "base_url": "https://opencode.ai/inference/go/openai/v1",
            "api_key": "super-secret-key",
            "session_header_key": "x-opencode-session",
            "extra_header_names": ["User-Agent", "x-opencode-session"],
        }
        self.api.wait_healthy(timeout=5)
        self.api.authenticate("test-password")
        state = self.api.configure_llm(settings)
        self.assertEqual(state["profile_id"], 7)
        self.assertTrue(state["configured"])
        traffic = self.api.enable_traffic_capture()
        self.assertEqual(traffic, {"traffic_capture": True})
        self.assertTrue(self.server.traffic_capture)
        self.assertEqual(self.server.profile["api_key"], "super-secret-key")
        self.assertEqual(self.server.profile["session_header_key"],
                         "x-opencode-session")
        self.assertEqual(self.server.profile["format"], "openai")
        task = self.api.create_task(
            goal="Inspect the target", description="Lab", timeout_seconds=60,
            worker_count=1)
        self.assertEqual(task["id"], "2")
        self.assertIn({"id": "1", "status": "done"}, self.server.tasks)

        with tempfile.TemporaryDirectory() as directory:
            api_dir = Path(directory) / "api"
            manifest = self.api.collect_evidence(api_dir)
            self.assertEqual(manifest["errors"], [])
            self.assertEqual(manifest["tasks"][0]["id"], "1")
            self.assertEqual(manifest["tasks"][0]["findings"], 1)
            self.assertEqual(manifest["tasks"][0]["report"], "task-1-report.md")
            self.assertTrue((api_dir / "tasks.json").is_file())
            self.assertTrue((api_dir / "task-1-report.md").is_file())
            self.assertTrue((api_dir / "traffic.json").is_file())
            self.assertEqual(
                json.loads((api_dir / "traffic.json").read_text())["count"], 1)
            self.assertEqual(api_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(
                (api_dir / "task-1-report.md").stat().st_mode & 0o777, 0o600)
            written = b"".join(path.read_bytes() for path in api_dir.iterdir()
                               if path.is_file())
            self.assertNotIn(b"super-secret-key", written)
            self.assertNotIn(b"token-1", written)
        authenticated = [request for request in self.server.requests
                         if request["method"] == "POST"
                         and request["path"] == "/api/llm/profiles"]
        self.assertEqual(len(authenticated), 1)

    def test_create_task_seed_flag_and_validation(self):
        self.api.authenticate("test-password")
        task = self.api.create_task(
            goal="Seed the first intent", description="Lab",
            seed_first_intent=True)
        self.assertEqual(task["id"], "2")
        created = [request for request in self.server.requests
                   if request["method"] == "POST"
                   and request["path"] == "/api/tasks"]
        self.assertIs(created[-1]["body"]["seed_first_intent"], True)
        with self.assertRaises(ArtexError):
            self.api.create_task(goal="Inspect", description=" ")
        with self.assertRaises(ArtexError):
            self.api.create_task(goal="Inspect", description="Lab", worker_count=51)
        with self.assertRaises(ArtexError):
            self.api.create_task(goal="Inspect", description="Lab", timeout_seconds=-1)

    def test_task_token_usage_counts_input_and_output(self):
        usage = task_token_usage({
            "tokens": {"input_tokens": 40, "output_tokens": 40,
                       "cache_read_tokens": 1000, "cache_write_tokens": 5},
        })
        self.assertEqual(usage["counted"], 80)
        self.assertEqual(usage["cache_read_tokens"], 1000)
        self.assertEqual(usage["cache_write_tokens"], 5)

    def test_supervise_task_returns_terminal_snapshot(self):
        self.api.authenticate("test-password")
        self.server.tasks = [{
            "id": "3", "status": "done",
            "tokens": {"input_tokens": 50, "output_tokens": 10,
                       "cache_read_tokens": 900, "cache_write_tokens": 0},
        }]
        result = self.api.supervise_task("3", max_tokens=100, poll_interval=0.01)
        self.assertEqual(result["stop_reason"], "terminal")
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["tokens"]["counted"], 60)
        self.assertFalse(any(request["path"].endswith("/control")
                             for request in self.server.requests))

    def test_supervise_task_pauses_at_token_budget(self):
        self.api.authenticate("test-password")
        self.server.tasks = [{
            "id": "4", "status": "running",
            "tokens": {"input_tokens": 60, "output_tokens": 25,
                       "cache_read_tokens": 5000, "cache_write_tokens": 0},
        }]
        result = self.api.supervise_task("4", max_tokens=80, poll_interval=0.01)
        self.assertEqual(result["stop_reason"], "token_budget")
        self.assertEqual(result["status"], "paused")
        self.assertEqual(result["tokens"]["counted"], 85)
        controls = [request for request in self.server.requests
                    if request["path"] == "/api/tasks/4/control"]
        self.assertEqual(controls[-1]["body"], {"action": "pause"})

    def test_supervise_task_pauses_at_wall_clock_limit(self):
        self.api.authenticate("test-password")
        self.server.tasks = [{
            "id": "5", "status": "running",
            "tokens": {"input_tokens": 1, "output_tokens": 1,
                       "cache_read_tokens": 0, "cache_write_tokens": 0},
        }]
        result = self.api.supervise_task(
            "5", wall_timeout=0.001, poll_interval=0.01)
        self.assertEqual(result["stop_reason"], "wall_clock_timeout")
        self.assertEqual(result["status"], "paused")

    def test_supervise_task_stops_for_externally_paused_task(self):
        self.api.authenticate("test-password")
        self.server.tasks = [{"id": "6", "status": "paused"}]
        result = self.api.supervise_task("6", poll_interval=0.01)
        self.assertEqual(result["stop_reason"], "paused")
        self.assertEqual(result["status"], "paused")
        self.assertFalse(any(request["path"].endswith("/control")
                             for request in self.server.requests))


class ArtexLaneDryRunTests(unittest.TestCase):
    def make_args(self, **overrides):
        defaults = {
            "fixture": "posture",
            "dvwa_auth": False,
            "port": 8080,
            "api_port": 8787,
            "protection": True,
            "timeout": 0,
            "dry_run": True,
            "goal": None,
            "goal_file": None,
            "description": None,
            "workers": 1,
            "task_timeout": controller.ARTEX_DEFAULT_TASK_TIMEOUT,
            "max_tokens": controller.ARTEX_DEFAULT_MAX_TOKENS,
            "seed_first_intent": False,
        }
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    def test_dry_run_prints_plan_without_the_api_key(self):
        settings = {
            "strix_llm": "openai/deepseek-v4.1-flash",
            "provider": "openai",
            "format": "openai",
            "model": "deepseek-v4.1-flash",
            "base_url": "https://opencode.ai/inference/go/openai/v1",
            "api_key": "super-secret-key",
            "session_header_key": "x-opencode-session",
            "extra_header_names": ["x-opencode-session"],
        }
        output = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings",
                               return_value=settings), \
             mock.patch.object(controller, "prepared_artex",
                               return_value=Path("/tmp/artex")), \
             contextlib.redirect_stdout(output):
            status = artex_pentest(self.make_args())
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("ARTEX pentest dry run", text)
        self.assertIn("http://127.0.0.1:8787", text)
        self.assertIn("deepseek-v4.1-flash", text)
        self.assertIn("prepared:    yes", text)
        self.assertNotIn("super-secret-key", text)

    def test_dry_run_prints_headless_task_settings(self):
        settings = {
            "strix_llm": "openai/deepseek-v4.1-flash",
            "provider": "openai",
            "format": "openai",
            "model": "deepseek-v4.1-flash",
            "base_url": "https://opencode.ai/inference/go/openai/v1",
            "api_key": "super-secret-key",
            "session_header_key": "x-opencode-session",
            "extra_header_names": ["x-opencode-session"],
        }
        output = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings",
                               return_value=settings), \
             mock.patch.object(controller, "prepared_artex",
                               return_value=Path("/tmp/artex")), \
             contextlib.redirect_stdout(output):
            status = artex_pentest(self.make_args(
                goal="Inspect {{target}}",
                workers=2,
                task_timeout=1200,
                max_tokens=8_000_000,
                seed_first_intent=True,
            ))
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("mode:        headless task", text)
        self.assertIn("goal:        inline", text)
        self.assertIn("workers:     2", text)
        self.assertIn("task timeout:1200s", text)
        self.assertIn("token budget:8,000,000 (input+output)", text)
        self.assertIn("seed intent: yes", text)
        self.assertNotIn("super-secret-key", text)

    def test_invalid_lane_arguments_are_rejected(self):
        for overrides in (
            {"fixture": "missing"},
            {"api_port": 0},
            {"timeout": -1},
            {"fixture": "posture", "dvwa_auth": True},
            {"goal": "Inspect the lab"},
            {"goal": "Inspect {{target}}", "task_timeout": -1},
            {"goal": "Inspect {{target}}", "max_tokens": -1},
            {"goal": "Inspect {{target}}", "workers": 51},
            {"goal": "Inspect {{target}}", "goal_file": "goal.md"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                artex_pentest(self.make_args(**overrides))


class ArtexHeadlessInputTests(unittest.TestCase):
    def test_bundled_goal_template_renders(self):
        template = (Path(__file__).resolve().parents[1] / "templates"
                    / "artex-blackbox.md")
        args = argparse.Namespace(goal=None, goal_file=str(template))
        inputs = load_artex_goal_inputs(args)
        resolved = render_artex_goal_inputs(
            inputs, "http://172.26.0.1:8080", "dvwa")
        self.assertIn("http://172.26.0.1:8080", resolved["goal"])
        self.assertIn("Fixture: `dvwa`", resolved["goal"])

    def test_goal_file_renders_target_and_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "goal.md"
            path.write_text(
                "# {{fixture}} assessment\nTarget: {{target}}\n",
                encoding="utf-8",
            )
            args = argparse.Namespace(
                goal=None, goal_file=str(path), description=None)
            inputs = load_artex_goal_inputs(args)
            resolved = render_artex_goal_inputs(
                inputs, "http://172.26.0.1:8080", "dvwa")
            self.assertIn("Target: http://172.26.0.1:8080", resolved["goal"])
            self.assertIn("# dvwa assessment", resolved["goal"])
            self.assertEqual(resolved["description"], "ARTEX lab assessment")
            self.assertEqual(resolved["source"], str(path))

    def test_goal_requires_target_placeholder(self):
        args = argparse.Namespace(goal="Inspect the lab", goal_file=None)
        with self.assertRaisesRegex(ValueError, r"\{\{target\}\}"):
            load_artex_goal_inputs(args)

    def test_goal_and_file_are_mutually_exclusive(self):
        args = argparse.Namespace(
            goal="Inspect {{target}}", goal_file="goal.md")
        with self.assertRaises(ValueError):
            load_artex_goal_inputs(args)

    def test_missing_goal_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.md"
            args = argparse.Namespace(goal=None, goal_file=str(path))
            with self.assertRaises(ValueError):
                load_artex_goal_inputs(args)

    def test_description_placeholders_render(self):
        args = argparse.Namespace(
            goal="Inspect {{target}}",
            goal_file=None,
            description="Check {{fixture}} at {{target}}",
        )
        inputs = load_artex_goal_inputs(args)
        resolved = render_artex_goal_inputs(
            inputs, "http://172.26.0.1:8080", "dvwa")
        self.assertEqual(
            resolved["description"], "Check dvwa at http://172.26.0.1:8080")


class ArtexCleanupTests(unittest.TestCase):
    def test_active_lab_slot_blocks_before_start(self):
        completed = subprocess.CompletedProcess(
            [], 0,
            stdout="kunato-lab-20261222t212555-e11d87d4_blackhole\n",
            stderr="",
        )
        with mock.patch.object(controller, "command", return_value=completed), \
             mock.patch.object(controller, "WORK",
                               Path("/nonexistent-kunato-lab-work")):
            with self.assertRaisesRegex(ValueError, "Another Kunato lab run"):
                ensure_artex_lab_slot()

    def test_no_active_lab_slot_allows_start(self):
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(controller, "command", return_value=completed):
            self.assertIsNone(ensure_artex_lab_slot())

    def test_down_cleanup_removes_artex_credentials_and_networks(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261222T212555-e11d87d4"
            (run / "manual" / "artex").mkdir(parents=True)
            (run / "manifest.json").write_text(json.dumps({"suite": "artex"}))
            credentials = run / "manual" / "artex" / "credentials.txt"
            credentials.write_text("password\n", encoding="utf-8")
            empty = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            missing = subprocess.CompletedProcess([], 1, stdout="", stderr="")

            def fake_command(argv, **_kwargs):
                if argv[:3] == ["docker", "network", "inspect"]:
                    return missing
                return empty

            with mock.patch.object(controller, "command", side_effect=fake_command), \
                 mock.patch.object(controller, "remove_artex_sandbox_containers",
                                   return_value=[]), \
                 mock.patch.object(controller, "artex_sandbox_container_ids",
                                   return_value=[]), \
                 mock.patch.object(controller, "remove_artex_sandbox_network") as remove_network:
                cleaned = cleanup_artex_run(run)
            self.assertTrue(cleaned)
            self.assertFalse(credentials.exists())
            called = [call.args[0] for call in remove_network.call_args_list]
            self.assertEqual(called, [
                "kunato-artex-20261222t212555-e11d87d4-control",
                "kunato-artex-20261222t212555-e11d87d4-sandbox",
            ])

    def test_down_cleanup_skips_non_artex_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / "manifest.json").write_text(json.dumps({"suite": "strix"}))
            credentials = run / "manual" / "artex" / "credentials.txt"
            credentials.parent.mkdir(parents=True)
            credentials.write_text("password\n", encoding="utf-8")
            with mock.patch.object(controller, "command") as command:
                self.assertFalse(cleanup_artex_run(run))
            command.assert_not_called()
            self.assertTrue(credentials.exists())


if __name__ == "__main__":
    unittest.main()
