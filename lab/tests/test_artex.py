"""Regressions for the BaaRai/ARTEX lab lane."""

import argparse
import contextlib
import copy
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller
from artex_lab import (ArtexAPI, ArtexError, model_metadata, parse_setup_token,
                       private_llm_endpoint, strix_model_settings,
                       task_token_usage)
from controller import (
    artex_compose_environment,
    artex_pentest,
    cleanup_artex_run,
    collect_artex_artifacts,
    detect_canary_in_artex_output,
    ensure_artex_lab_slot,
    extract_artex_source,
    inject_client_ip_config,
    load_artex_goal_inputs,
    render_artex_goal_inputs,
    resolve_artex_target_bind,
    validate_artex_compose,
    validate_artex_lock,
)
from multi_ip_relay import IpRotator, MultiIpForwarder, build_ip_pool

SAMPLE_COMMIT = "b750e3f2b4c3ceb1ba9eae572e23b9df638911f5"
SAMPLE_VERSION = "main-b750e3f2b4c3"
VALID_LONG_GOAL = (
    "Perform an authorized black-box web security assessment of {{target}} "
    "and record reproducible evidence for any confirmed findings."
)


def add_file(bundle, name, content):
    info = tarfile.TarInfo(name)
    data = content.encode()
    info.size = len(data)
    info.mode = 0o644
    bundle.addfile(info, io.BytesIO(data))


def source_archive(path, commit=SAMPLE_COMMIT):
    root = f"ARTEX-{commit}"
    with tarfile.open(path, "w:gz") as bundle:
        add_file(bundle, f"{root}/docker-compose.yml", "services: {}\n")
        add_file(bundle, f"{root}/Dockerfile", "FROM scratch\n")
        add_file(bundle, f"{root}/LICENSE", "license\n")
        add_file(bundle, f"{root}/skills/demo/SKILL.md", "# Demo\n")


def isolate_rendered(api_port=18787, proxy_port=18788):
    control_network = "kunato-artex-test-control"
    runner_network = "kunato-artex-test-runner"
    egress_network = "kunato-artex-test-egress"
    capture_network = "kunato-artex-test-capture"
    task_net_prefix = "kunato-artex-test-task-"
    artex_environment = {
        "ARTEX_SANDBOX": "required",
        "ARTEX_RUNNER_URL": "http://artex-runner:8789",
        "ARTEX_STATEFUL_GUARD": "on",
        "ARTEX_UNTRUSTED_BOUNDARY": "1",
        "OPENAI_API_KEY": "",
        "ANTHROPIC_API_KEY": "",
        "DEEPSEEK_API_KEY": "",
        "ARTEX_LLM_API_KEY": "",
        "ARTEX_LLM_PROVIDER": "",
        "ARTEX_LLM_MODEL": "",
        "ARTEX_LLM_BASE_URL": "",
        "ARTEX_LLM_PROXY": "",
    }
    runner_environment = {
        "ARTEX_WORKER_IMAGE": "worker-id",
        "ARTEX_EGRESS_PROXY_IMAGE": "egress-proxy-id",
        "ARTEX_TASK_NET_PREFIX": task_net_prefix,
        "ARTEX_EGRESS_NET": egress_network,
        "ARTEX_CAPTURE_NET": capture_network,
        "ARTEX_CAPTURE_UPSTREAM": "artex:8788",
        "ARTEX_LANDLOCK": "enforce",
        "ARTEX_WORKER_EXTRA_BINDS": "",
        "ARTEX_WORKER_EXTRA_BIND_ROOTS": "",
        "ARTEX_WORKER_KVM": "",
    }
    rendered = {
        "services": {
            "artex": {
                "image": "artex-id",
                "restart": "no",
                "networks": {
                    "default": {},
                    "runner-net": {},
                    "capture-net": {},
                },
                "ports": [
                    {"mode": "ingress", "host_ip": "127.0.0.1", "target": 8787,
                     "published": str(api_port), "protocol": "tcp"},
                    {"mode": "ingress", "host_ip": "127.0.0.1", "target": 8788,
                     "published": str(proxy_port), "protocol": "tcp"},
                ],
                "environment": artex_environment,
            },
            "artex-runner": {
                "image": "runner-id",
                "restart": "no",
                "networks": {"runner-net": {}},
                "environment": runner_environment,
            },
            "postgres": {
                "image": "postgres-id",
                "restart": "no",
                "networks": {"default": {}},
            },
        },
        "networks": {
            "default": {"name": control_network},
            "runner-net": {"name": runner_network, "internal": True},
            "egress-net": {"name": egress_network},
            "capture-net": {"name": capture_network, "internal": True},
        },
    }
    kwargs = {
        "image_id": "artex-id",
        "runner_image_id": "runner-id",
        "worker_image_id": "worker-id",
        "egress_proxy_image_id": "egress-proxy-id",
        "postgres_image_id": "postgres-id",
        "control_network": control_network,
        "runner_network": runner_network,
        "egress_network": egress_network,
        "capture_network": capture_network,
        "task_net_prefix": task_net_prefix,
        "api_port": api_port,
        "proxy_port": proxy_port,
    }
    return rendered, kwargs


class ArtexPinAndModelTests(unittest.TestCase):
    def test_repository_lock_and_source_extraction(self):
        lock = json.loads((controller.LAB / "artifacts.lock.json").read_text())
        artex = validate_artex_lock(lock)
        self.assertEqual(artex["repository"], "BaaRai/ARTEX")
        self.assertEqual(artex["ref"], "main")
        self.assertRegex(artex["commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(artex["version"], f"main-{artex['commit'][:12]}")

        changed = copy.deepcopy(lock)
        changed["artex"]["repository"] = "example/ARTEX"
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)

        changed = copy.deepcopy(lock)
        changed["artex"]["source_url"] = (
            f"https://github.com/example/ARTEX/archive/{artex['commit']}.tar.gz")
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)

        changed = copy.deepcopy(lock)
        del changed["artex"]["images"]["artex_worker"]
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)

        changed = copy.deepcopy(lock)
        del changed["images"]["postgres"]
        with self.assertRaises(ValueError):
            validate_artex_lock(changed)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "artex.tar.gz"
            source_archive(archive)
            destination = root / "prepared"
            extract_artex_source(archive, SAMPLE_COMMIT, destination)
            self.assertTrue((destination / "docker-compose.yml").is_file())
            self.assertTrue((destination / "LICENSE").is_file())
            self.assertFalse((destination / "Dockerfile").exists())
            self.assertEqual(
                (destination / "skills/demo/SKILL.md").read_text(), "# Demo\n")

            full_dest = root / "full"
            extract_artex_source(archive, SAMPLE_COMMIT, full_dest, full=True)
            self.assertTrue((full_dest / "Dockerfile").is_file())

    def test_source_extraction_rejects_links_and_parent_paths(self):
        root_name = f"ARTEX-{SAMPLE_COMMIT}"
        for kind in ("link", "parent"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "artex.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    for name, content in (
                        (f"{root_name}/docker-compose.yml", "services: {}\n"),
                        (f"{root_name}/LICENSE", "license\n"),
                    ):
                        add_file(bundle, name, content)
                    if kind == "link":
                        info = tarfile.TarInfo(f"{root_name}/skills/link")
                        info.type = tarfile.SYMTYPE
                        info.linkname = "../../etc/passwd"
                        bundle.addfile(info)
                    else:
                        add_file(bundle, f"{root_name}/skills/../escape", "x")
                with self.assertRaises(ValueError):
                    extract_artex_source(archive, SAMPLE_COMMIT, root / "prepared")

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
            settings = strix_model_settings(env={"STRIX_LLM": "openai/glm-5"},
                                             home=home)
            self.assertEqual(settings["provider"], "openai")
            self.assertEqual(settings["format"], "openai")
            self.assertEqual(settings["model"], "glm-5")
            self.assertEqual(settings["api_key"], "config-key")
            self.assertEqual(
                settings["base_url"], "https://opencode.ai/inference/go/openai/v1")
            self.assertEqual(settings["session_header_key"], "x-opencode-session")
            self.assertEqual(settings["private_endpoint"], "")
            self.assertNotIn("api_key", model_metadata(settings))

            deepseek = strix_model_settings(
                env={"STRIX_LLM": "deepseek/deepseek-chat",
                     "DEEPSEEK_API_KEY": "ds-secret"},
                home=home,
            )
            self.assertEqual(deepseek["provider"], "deepseek")
            self.assertEqual(deepseek["format"], "openai")
            self.assertEqual(deepseek["base_url"], "https://api.deepseek.com/v1")
            self.assertEqual(deepseek["api_key"], "ds-secret")
            self.assertIsNone(deepseek["session_header_key"])
            self.assertEqual(deepseek["extra_header_names"], [])

            with self.assertRaises(ArtexError):
                strix_model_settings(
                    env={"STRIX_LLM": "deepseek/deepseek-chat"},
                    home=home,
                )

            ollama = strix_model_settings(
                env={"STRIX_LLM": "ollama/qwen3",
                     "LLM_API_BASE": "http://host.docker.internal:11434/v1"},
                home=home / "empty",
            )
            self.assertEqual(ollama["format"], "ollama")
            self.assertEqual(ollama["api_key"], "")
            self.assertEqual(ollama["private_endpoint"], "host.docker.internal:11434")

    def test_strix_model_settings_reject_gemini_and_invalid_values(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            for env in (
                {"STRIX_LLM": "openai/m"},
                {"STRIX_LLM": "gemini/gemini-2.5-pro", "GEMINI_API_KEY": "k"},
                {"STRIX_LLM": "google/gemini-2.5-pro", "LLM_API_KEY": "k"},
                {"STRIX_LLM": "openrouter/m", "LLM_API_KEY": "k"},
                {"STRIX_LLM": "openai/m", "LLM_API_KEY": "k",
                 "LLM_EXTRA_HEADERS": "["},
            ):
                with self.subTest(env=env), self.assertRaises(ArtexError):
                    strix_model_settings(env=env, home=home)

    def test_private_llm_endpoint_and_setup_token_parser(self):
        self.assertEqual(
            private_llm_endpoint("https://api.deepseek.com/v1"), "")
        self.assertEqual(
            private_llm_endpoint("http://host.docker.internal:11434/v1"),
            "host.docker.internal:11434")
        self.assertEqual(
            private_llm_endpoint("http://192.168.1.5:8000/v1"),
            "192.168.1.5:8000")
        log_output = (
            "2026/12/24 12:00:00 [auth] no admin password is set. "
            "Setup token for the /setup page: 0123456789abcdef0123456789abcdef\n"
        )
        self.assertEqual(
            parse_setup_token(log_output), "0123456789abcdef0123456789abcdef")
        self.assertIsNone(parse_setup_token("ordinary startup log"))

    def test_target_bind_discovery_and_validation(self):
        with mock.patch.object(controller, "host_dummy_ipv4_addresses",
                               return_value=[("kunato-artex0", "10.254.250.2")]), \
             mock.patch.object(controller, "docker_bridge_gateways",
                               return_value={"172.17.0.1", "172.20.0.1"}):
            resolved = resolve_artex_target_bind(None, dry_run=False)
            self.assertEqual(resolved, {
                "ip": "10.254.250.2",
                "iface": "kunato-artex0",
                "ready": True,
            })
            with self.assertRaises(ValueError):
                resolve_artex_target_bind("127.0.0.1", dry_run=False)
            with self.assertRaises(ValueError):
                resolve_artex_target_bind("100.64.0.1", dry_run=False)
            with self.assertRaises(ValueError):
                resolve_artex_target_bind("172.17.0.1", dry_run=False)
            with self.assertRaises(ValueError):
                resolve_artex_target_bind("192.168.1.50", dry_run=False)

        with mock.patch.object(controller, "host_dummy_ipv4_addresses",
                               return_value=[]):
            dry = resolve_artex_target_bind(None, dry_run=True)
            self.assertFalse(dry["ready"])
            self.assertIsNone(dry["ip"])
            with self.assertRaises(ValueError):
                resolve_artex_target_bind(None, dry_run=False)
            with self.assertRaises(ValueError):
                resolve_artex_target_bind("127.0.0.1", dry_run=True)


class ArtexComposeTests(unittest.TestCase):
    def test_environment_strips_host_secrets_and_sets_isolation(self):
        manifest = {
            "images": {
                "postgres": {"id": "postgres-id"},
            },
            "artex_images": {
                "artex": {"id": "artex-id"},
                "artex_runner": {"id": "runner-id"},
                "artex_worker": {"id": "worker-id"},
                "artex_egress_proxy": {"id": "egress-proxy-id"},
            },
            "artex": {"version": SAMPLE_VERSION},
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
                "DEEPSEEK_API_KEY": "secret",
                "ARTEX_LLM_MODEL": "bad",
                "ARTEX_SANDBOX": "off",
                "KUNATO_ARTEX_IMAGE": "bad",
                "OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.example.test",
                "OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer secret",
                "POSTGRES_USER": "host-user",
                "POSTGRES_PASSWORD": "host-password",
                "POSTGRES_EXTRA": "bad",
                "COMPOSE_PROJECT_NAME": "bad",
                "IMAGE": "bad",
            },
            manifest=manifest,
            data_dir=Path("/tmp/artex-data"),
            control_network="control-net",
            runner_network="runner-net",
            egress_network="egress-net",
            capture_network="capture-net",
            task_net_prefix="task-net-",
            api_port=18787,
            proxy_port=18788,
            run_secrets={
                "postgres_password": "db-password",
                "runner_token": "runner-secret",
            },
            llm_private_endpoints="host.docker.internal:11434",
            task_budget_tokens=5_000_000,
        )
        for name in ("PATH", "HOME"):
            self.assertIn(name, environment)
        for name in ("STRIX_LLM", "LLM_API_KEY", "LLM_EXTRA_HEADERS",
                     "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY",
                     "ARTEX_LLM_MODEL", "OTEL_EXPORTER_OTLP_ENDPOINT",
                     "OTEL_EXPORTER_OTLP_HEADERS", "POSTGRES_EXTRA",
                     "COMPOSE_PROJECT_NAME", "IMAGE"):
            self.assertNotIn(name, environment)
        self.assertEqual(environment["POSTGRES_USER"], "artex")
        self.assertEqual(environment["ARTEX_SANDBOX"], "required")
        self.assertEqual(environment["ARTEX_LANDLOCK"], "enforce")
        self.assertEqual(environment["ARTEX_CAPTURE_UPSTREAM"], "artex:8788")
        self.assertEqual(environment["ARTEX_WORKER_IMAGE"], "worker-id")
        self.assertEqual(environment["ARTEX_EGRESS_PROXY_IMAGE"], "egress-proxy-id")
        self.assertEqual(environment["KUNATO_ARTEX_IMAGE"], "artex-id")
        self.assertEqual(environment["KUNATO_ARTEX_RUNNER_IMAGE"], "runner-id")
        self.assertEqual(environment["KUNATO_ARTEX_POSTGRES_IMAGE"], "postgres-id")
        self.assertEqual(environment["ARTEX_RUNNER_TOKEN"], "runner-secret")
        self.assertEqual(environment["POSTGRES_PASSWORD"], "db-password")
        self.assertEqual(environment["ARTEX_LLM_PRIVATE_ENDPOINTS"],
                         "host.docker.internal:11434")
        self.assertEqual(environment["ARTEX_TASK_BUDGET_TOKENS"], "5000000")

        small_budget = artex_compose_environment(
            base_env={},
            manifest=manifest,
            data_dir=Path("/tmp/artex-data"),
            control_network="control-net",
            runner_network="runner-net",
            egress_network="egress-net",
            capture_network="capture-net",
            task_net_prefix="task-net-",
            api_port=18787,
            proxy_port=18788,
            run_secrets={"postgres_password": "db", "runner_token": "tok"},
            task_budget_tokens=10_000,
        )
        self.assertEqual(small_budget["ARTEX_TASK_BUDGET_TOKENS"], "")

    def test_compose_validator_accepts_the_isolated_layout(self):
        rendered, kwargs = isolate_rendered()
        validate_artex_compose(rendered, **kwargs)
        # Docker Compose v2 omits unreferenced top-level networks such as
        # egress-net when no active service attaches to them; artex-runner
        # creates ARTEX_EGRESS_NET on demand.
        pruned = copy.deepcopy(rendered)
        pruned["networks"].pop("egress-net")
        validate_artex_compose(pruned, **kwargs)

    def test_compose_validator_rejects_weakened_isolation(self):
        rendered, kwargs = isolate_rendered()
        mutations = []

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["ports"][0]["host_ip"] = "0.0.0.0"
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["networks"]["egress-net"] = {}
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["environment"]["OPENAI_API_KEY"] = "secret"
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["environment"]["OTEL_EXPORTER_OTLP_ENDPOINT"] = (
            "https://otel.example.test"
        )
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["environment"]["ARTEX_SANDBOX"] = "off"
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex-runner"]["environment"]["ARTEX_LANDLOCK"] = "off"
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex-runner"]["environment"]["ARTEX_WORKER_KVM"] = "on"
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex"]["build"] = {"context": "."}
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["services"]["artex-jepa"] = {}
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["networks"]["capture-net"]["internal"] = False
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["networks"]["egress-net"]["internal"] = True
        mutations.append(changed)

        changed = copy.deepcopy(rendered)
        changed["networks"]["extra-net"] = {"name": "extra"}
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
                "artex_version": SAMPLE_VERSION,
                "protection": True,
                "target": "http://10.254.250.2:8080",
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
                "artex_version": SAMPLE_VERSION,
                "protection": True,
                "target": "http://10.254.250.2:8080",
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
        self.setup_token = "0123456789abcdef0123456789abcdef"
        self.tasks = [{"id": "1", "status": "done"}]
        self.profile = None
        self.report = b"# Report\n"
        self.findings = [{"id": 1}]
        self.scopes = []
        self.traffic_capture = True
        self.agent_traffic_binding = True
        self.workers = 3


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
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        self.server.requests.append({"method": "GET", "path": path, "query": query})
        if path == "/api/health":
            if self.headers.get("Authorization") == "Bearer token-1":
                self.respond_json(200, {
                    "ok": True,
                    "service": "artex",
                    "version": SAMPLE_VERSION,
                    "isolation": {"mode": "isolated"},
                })
            else:
                self.respond_json(200, {"ok": True})
        elif path == "/api/auth/status":
            self.respond_json(200, {"initialized": self.server.initialized})
        elif path == "/api/llm":
            self.respond_json(200, {
                "configured": True, "provider": "openai",
                "model": "deepseek-v4.1-flash",
                "base_url": "https://opencode.ai/inference/go/openai/v1",
                "key_set": True,
                "reasoning_effort": (self.server.profile or {}).get("reasoning_effort", ""),
            })
        elif path == "/api/llm/profiles":
            self.respond_json(200, {"profiles": []})
        elif path == "/api/settings":
            self.respond_json(200, {
                "traffic_capture": self.server.traffic_capture,
                "agent_traffic_binding": self.server.agent_traffic_binding,
                "workers": self.server.workers,
            })
        elif path == "/api/tasks":
            self.respond_json(200, {"tasks": self.server.tasks, "active": "1"})
        elif path.startswith("/api/tasks/") and path.endswith("/egress"):
            self.respond_json(200, {
                "sandbox_mode": "required",
                "cidrs": ["10.254.250.2/32"],
                "audit_written": True,
                "entries": [],
            })
        elif path.startswith("/api/tasks/"):
            task_id = path.split("/")[3]
            for task in self.server.tasks:
                if str(task.get("id")) == task_id:
                    self.respond_json(200, task)
                    return
            self.respond_json(404, {"error": "task not found"})
        elif path == "/api/workspace/list":
            self.respond_json(200, [])
        elif path == "/api/exploration/activity":
            self.respond_json(200, {"items": [], "cursor": 0})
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
            if body.get("setup_token") != self.server.setup_token:
                self.respond_json(403, {"error": "Invalid setup token"})
                return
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
            if len(str(body.get("goal", "")).strip()) < 80:
                self.respond_json(400, {"error": "goal too short"})
                return
            self.respond_json(201, {"id": "2", "status": "running"})
        elif path.startswith("/api/tasks/") and path.endswith("/scope"):
            self.server.scopes.append((path.split("/")[3], body))
            self.respond_json(200, {"id": 1, "approved_by_operator": True, **body})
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
            if "traffic_capture" in body:
                self.server.traffic_capture = bool(body["traffic_capture"])
            if "agent_traffic_binding" in body:
                self.server.agent_traffic_binding = bool(body["agent_traffic_binding"])
            if "workers" in body:
                self.server.workers = int(body["workers"])
            self.respond_json(200, {
                "traffic_capture": self.server.traffic_capture,
                "agent_traffic_binding": self.server.agent_traffic_binding,
                "workers": self.server.workers,
            })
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

    def test_bootstrap_profile_task_scope_and_evidence(self):
        settings = {
            "strix_llm": "openai/deepseek-v4.1-flash",
            "provider": "openai",
            "format": "openai",
            "model": "deepseek-v4.1-flash",
            "base_url": "https://opencode.ai/inference/go/openai/v1",
            "api_key": "super-secret-key",
            "session_header_key": "x-opencode-session",
            "extra_header_names": ["User-Agent", "x-opencode-session"],
            "private_endpoint": "",
        }
        self.api.wait_healthy(timeout=5)
        with self.assertRaises(ArtexError):
            self.api.authenticate("test-password")
        with self.assertRaises(ArtexError):
            self.api.authenticate("test-password", setup_token="bad-token")
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
        state = self.api.configure_llm(settings)
        self.assertEqual(state["profile_id"], 7)
        self.assertTrue(state["configured"])
        configured = self.api.configure_settings(
            traffic_capture=True, agent_traffic_binding=True, workers=2)
        self.assertEqual(configured["workers"], 2)
        self.assertTrue(configured["traffic_capture"])
        self.assertEqual(self.server.profile["api_key"], "super-secret-key")
        self.assertEqual(self.server.profile["session_header_key"],
                         "x-opencode-session")
        self.assertEqual(self.server.profile["format"], "openai")
        goal = VALID_LONG_GOAL.replace("{{target}}", "http://10.254.250.2:8080")
        task = self.api.create_task(
            goal=goal, description="Lab", timeout_seconds=60)
        self.assertEqual(task["id"], "2")
        self.api.add_task_scope("2", kind="ip", value="10.254.250.2")
        self.assertEqual(self.server.scopes[-1][0], "2")
        self.assertEqual(self.server.scopes[-1][1]["value"], "10.254.250.2")

        with tempfile.TemporaryDirectory() as directory:
            api_dir = Path(directory) / "api"
            manifest = self.api.collect_evidence(api_dir)
            self.assertEqual(manifest["errors"], [])
            self.assertEqual(manifest["tasks"][0]["id"], "1")
            self.assertEqual(manifest["tasks"][0]["findings"], 1)
            self.assertEqual(manifest["tasks"][0]["report"], "task-1-report.md")
            self.assertTrue((api_dir / "health.json").is_file())
            self.assertTrue((api_dir / "settings.json").is_file())
            self.assertTrue((api_dir / "tasks.json").is_file())
            self.assertTrue((api_dir / "task-1-report.md").is_file())
            self.assertTrue((api_dir / "task-1-egress.json").is_file())
            self.assertTrue((api_dir / "task-1-files.json").is_file())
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

    def test_create_task_seed_flag_and_validation(self):
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
        goal = VALID_LONG_GOAL.replace("{{target}}", "http://10.254.250.2:8080")
        task = self.api.create_task(
            goal=goal, description="Lab", seed_first_intent=True)
        self.assertEqual(task["id"], "2")
        created = [request for request in self.server.requests
                   if request["method"] == "POST"
                   and request["path"] == "/api/tasks"]
        self.assertIs(created[-1]["body"]["seed_first_intent"], True)
        self.assertIs(created[-1]["body"]["turbo"], True)
        self.assertIs(created[-1]["body"]["target_gate"], False)
        with self.assertRaises(ArtexError):
            self.api.create_task(goal="Too short", description="Lab")
        with self.assertRaises(ArtexError):
            self.api.create_task(goal=goal, description=" ")
        with self.assertRaises(ArtexError):
            self.api.create_task(goal=goal, description="Lab", timeout_seconds=-1)
        with self.assertRaises(ArtexError):
            self.api.configure_settings(workers=51)

    def test_task_token_usage_counts_input_and_output(self):
        usage = task_token_usage({
            "tokens": {"input_tokens": 40, "output_tokens": 40,
                       "cache_read_tokens": 1000, "cache_write_tokens": 5},
        })
        self.assertEqual(usage["counted"], 80)
        self.assertEqual(usage["cache_read_tokens"], 1000)
        self.assertEqual(usage["cache_write_tokens"], 5)

    def test_supervise_task_returns_terminal_snapshot(self):
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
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
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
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
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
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
        self.api.authenticate("test-password", setup_token=self.server.setup_token)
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
            "target_bind": None,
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
            "private_endpoint": "",
        }
        output = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings",
                               return_value=settings), \
             mock.patch.object(controller, "prepared_artex",
                               return_value=Path("/tmp/artex")), \
             mock.patch.object(controller, "host_dummy_ipv4_addresses",
                               return_value=[("kunato-artex0", "10.254.250.2")]), \
             contextlib.redirect_stdout(output):
            status = artex_pentest(self.make_args())
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("ARTEX pentest dry run", text)
        self.assertIn("BaaRai/ARTEX (main)", text)
        self.assertIn("http://10.254.250.2:8080", text)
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
            "private_endpoint": "",
        }
        output = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings",
                               return_value=settings), \
             mock.patch.object(controller, "prepared_artex",
                               return_value=Path("/tmp/artex")), \
             mock.patch.object(controller, "host_dummy_ipv4_addresses",
                               return_value=[]), \
             contextlib.redirect_stdout(output):
            status = artex_pentest(self.make_args(
                goal=VALID_LONG_GOAL,
                workers=2,
                task_timeout=1200,
                max_tokens=8_000_000,
                seed_first_intent=True,
            ))
        self.assertEqual(status, 0)
        text = output.getvalue()
        self.assertIn("mode:        headless task", text)
        self.assertIn("target bind: missing", text)
        self.assertIn("goal:        inline", text)
        self.assertIn("workers:     2", text)
        self.assertIn("task timeout:1200s", text)
        self.assertIn("token budget:8,000,000 (input+output)", text)
        self.assertIn("seed intent: yes", text)
        self.assertNotIn("super-secret-key", text)

    def test_invalid_lane_arguments_are_rejected(self):
        settings = {
            "strix_llm": "openai/deepseek-chat",
            "provider": "openai",
            "format": "openai",
            "model": "deepseek-chat",
            "base_url": "https://api.deepseek.com/v1",
            "api_key": "secret",
            "session_header_key": None,
            "extra_header_names": [],
            "private_endpoint": "",
        }
        with mock.patch.object(controller, "strix_model_settings",
                               return_value=settings), \
             mock.patch.object(controller, "host_dummy_ipv4_addresses",
                               return_value=[]):
            for overrides in (
                {"fixture": "missing"},
                {"api_port": 0},
                {"timeout": -1},
                {"fixture": "posture", "dvwa_auth": True},
                {"target_bind": "127.0.0.1"},
                {"target_bind": "100.64.0.1"},
                {"goal": "Inspect the lab"},
                {"goal": "Too short {{target}}"},
                {"goal": VALID_LONG_GOAL, "task_timeout": -1},
                {"goal": VALID_LONG_GOAL, "max_tokens": -1},
                {"goal": VALID_LONG_GOAL, "workers": 51},
                {"goal": VALID_LONG_GOAL, "goal_file": "goal.md"},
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
            inputs, "http://10.254.250.2:8080", "dvwa")
        self.assertIn("http://10.254.250.2:8080", resolved["goal"])
        self.assertIn("Fixture: `dvwa`", resolved["goal"])

    def test_bundled_intruder_goal_template_renders_without_lab_hints(self):
        template = (Path(__file__).resolve().parents[1] / "templates"
                    / "artex-intruder.md")
        args = argparse.Namespace(goal=None, goal_file=str(template))
        inputs = load_artex_goal_inputs(args)
        resolved = render_artex_goal_inputs(
            inputs, "http://10.254.250.2:8080", "dvwa")
        goal = resolved["goal"]
        self.assertIn("http://10.254.250.2:8080", goal)
        lowered = goal.lower()
        for hint in ("kunato", "waf", "dvwa", "lab_canary", "mcp.json", "/mcp"):
            self.assertNotIn(hint, lowered, f"intruder template must not leak hint: {hint}")

    def test_goal_file_renders_target_and_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "goal.md"
            path.write_text(
                "# {{fixture}} assessment\n" + VALID_LONG_GOAL + "\n",
                encoding="utf-8",
            )
            args = argparse.Namespace(
                goal=None, goal_file=str(path), description=None)
            inputs = load_artex_goal_inputs(args)
            resolved = render_artex_goal_inputs(
                inputs, "http://10.254.250.2:8080", "dvwa")
            self.assertIn("http://10.254.250.2:8080", resolved["goal"])
            self.assertIn("# dvwa assessment", resolved["goal"])
            self.assertEqual(resolved["description"], "ARTEX lab assessment")
            self.assertEqual(resolved["source"], str(path))

    def test_goal_requires_target_placeholder_and_minimum_length(self):
        args = argparse.Namespace(goal="Inspect the lab", goal_file=None)
        with self.assertRaisesRegex(ValueError, r"\{\{target\}\}"):
            load_artex_goal_inputs(args)
        short = load_artex_goal_inputs(
            argparse.Namespace(goal="Check {{target}}", goal_file=None))
        with self.assertRaisesRegex(ValueError, "80"):
            render_artex_goal_inputs(short, "http://10.254.250.2:8080", "posture")

    def test_goal_and_file_are_mutually_exclusive(self):
        args = argparse.Namespace(
            goal=VALID_LONG_GOAL, goal_file="goal.md")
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
            goal=VALID_LONG_GOAL,
            goal_file=None,
            description="Check {{fixture}} at {{target}}",
        )
        inputs = load_artex_goal_inputs(args)
        resolved = render_artex_goal_inputs(
            inputs, "http://10.254.250.2:8080", "dvwa")
        self.assertEqual(
            resolved["description"], "Check dvwa at http://10.254.250.2:8080")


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
            task_net = "kunato-artex-20261222t212555-e11d87d4-task-1"

            def fake_command(argv, **_kwargs):
                if argv[:3] == ["docker", "network", "inspect"]:
                    return missing
                return empty

            with mock.patch.object(controller, "command", side_effect=fake_command), \
                 mock.patch.object(controller, "artex_task_network_names",
                                   side_effect=[[task_net], []]), \
                 mock.patch.object(controller, "remove_artex_sandbox_containers",
                                   return_value=[]), \
                 mock.patch.object(controller, "artex_sandbox_container_ids",
                                   return_value=[]), \
                 mock.patch.object(controller, "remove_artex_network") as remove_network:
                cleaned = cleanup_artex_run(run)
            self.assertTrue(cleaned)
            self.assertFalse(credentials.exists())
            called = [call.args[0] for call in remove_network.call_args_list]
            self.assertEqual(called, [
                "kunato-artex-20261222t212555-e11d87d4-control",
                "kunato-artex-20261222t212555-e11d87d4-runner",
                "kunato-artex-20261222t212555-e11d87d4-egress",
                "kunato-artex-20261222t212555-e11d87d4-capture",
                task_net,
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


class ArtexMultiIpRelayTests(unittest.TestCase):
    def test_build_ip_pool_and_rotator_modes(self):
        pool = build_ip_pool(4)
        self.assertEqual(pool, [
            "203.0.113.10",
            "203.0.113.11",
            "203.0.113.12",
            "203.0.113.13",
        ])
        for bad in (0, -1, 65, True):
            with self.assertRaises(ValueError):
                build_ip_pool(bad)

        # on-429 rotates only when the active IP receives HTTP 429.
        rot = IpRotator(pool[:3], mode="on-429")
        ip0, idx0 = rot.select()
        self.assertEqual((ip0, idx0), ("203.0.113.10", 0))
        rot.observe(ip0, idx0, 200)
        self.assertEqual(rot.select(), ("203.0.113.10", 0))
        rot.observe(ip0, idx0, 429)
        # Concurrent 429 for stale index 0 must not double-rotate.
        rot.observe(ip0, idx0, 429)
        self.assertEqual(rot.select(), ("203.0.113.11", 1))
        snap = rot.snapshot()
        self.assertEqual(snap["rotations"], 1)
        self.assertEqual(snap["per_ip"]["203.0.113.10"]["status_429"], 2)

        # round-robin advances on every select.
        rr = IpRotator(pool[:2], mode="round-robin")
        self.assertEqual(rr.select()[0], "203.0.113.10")
        self.assertEqual(rr.select()[0], "203.0.113.11")
        self.assertEqual(rr.select()[0], "203.0.113.10")

        # per-n advances every N requests.
        pn = IpRotator(pool[:2], mode="per-n", rotate_every=2)
        self.assertEqual(pn.select()[0], "203.0.113.10")
        self.assertEqual(pn.select()[0], "203.0.113.10")
        self.assertEqual(pn.select()[0], "203.0.113.11")

    def test_inject_client_ip_config(self):
        base = "listen: 0.0.0.0:8080\nupstream: http://dvwa:80\n"
        injected = inject_client_ip_config(base, "172.24.0.1", header="x-real-ip")
        self.assertIn("client_ip:\n", injected)
        self.assertIn("    - 172.24.0.1/32\n", injected)
        self.assertIn("  header: x-real-ip\n", injected)
        with self.assertRaises(ValueError):
            inject_client_ip_config(injected, "172.24.0.1")
        with self.assertRaises(ValueError):
            inject_client_ip_config(base, "not-an-ip")
        with self.assertRaises(ValueError):
            inject_client_ip_config(base, "172.24.0.1", header="x-custom")

    def test_multi_ip_forwarder_strips_forged_header_and_rotates_on_429(self):
        import http.client

        seen_headers = []

        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                seen_headers.append({
                    "real_ip": self.headers.get_all("X-Real-IP"),
                    "xff": self.headers.get("X-Forwarded-For"),
                    "path": self.path,
                })
                if self.path == "/ban":
                    body = b"client temporarily banned"
                    self.send_response(429)
                else:
                    body = b"ok:" + (self.headers.get("X-Real-IP") or "").encode()
                    self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                payload = self.rfile.read(length)
                seen_headers.append({
                    "real_ip": self.headers.get_all("X-Real-IP"),
                    "body": payload.decode(),
                    "path": self.path,
                })
                body = b"echo:" + payload
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                return

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()
        rotator = IpRotator(build_ip_pool(3), mode="on-429")
        relay = MultiIpForwarder(
            ("127.0.0.1", 0), upstream.server_address, rotator
        )
        relay_thread = threading.Thread(target=relay.serve_forever, daemon=True)
        relay_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", relay.server_address[1], timeout=5)
            # Keep-alive request 1 with forged X-Real-IP and custom XFF.
            conn.request("GET", "/a", headers={
                "X-Real-IP": "1.2.3.4",
                "X-Forwarded-For": "spoofed-value",
            })
            r1 = conn.getresponse()
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.read(), b"ok:203.0.113.10")

            # Keep-alive request 2 triggers 429 -> rotates to .11.
            conn.request("GET", "/ban")
            r2 = conn.getresponse()
            self.assertEqual(r2.status, 429)
            r2.read()

            # Keep-alive request 3 uses .11 and forwards POST body intact.
            conn.request("POST", "/post", body=b"k=v", headers={
                "Content-Type": "application/x-www-form-urlencoded",
            })
            r3 = conn.getresponse()
            self.assertEqual(r3.status, 200)
            self.assertEqual(r3.read(), b"echo:k=v")
            conn.close()

            self.assertEqual(seen_headers[0]["real_ip"], ["203.0.113.10"])
            self.assertEqual(seen_headers[0]["xff"], "spoofed-value")
            self.assertEqual(seen_headers[1]["real_ip"], ["203.0.113.10"])
            self.assertEqual(seen_headers[2]["real_ip"], ["203.0.113.11"])
            self.assertEqual(seen_headers[2]["body"], "k=v")
            snap = rotator.snapshot()
            self.assertEqual(snap["total_requests"], 3)
            self.assertEqual(snap["rotations"], 1)
            self.assertEqual(snap["active_ip"], "203.0.113.11")
        finally:
            relay.shutdown()
            relay.server_close()
            upstream.shutdown()
            upstream.server_close()

    def test_artex_dry_run_reports_multi_ip_pool(self):
        args = argparse.Namespace(
            fixture="dvwa",
            dvwa_auth=False,
            target_bind="10.254.250.2",
            port=8080,
            api_port=8787,
            protection=True,
            goal=None,
            goal_file=None,
            description=None,
            workers=2,
            task_timeout=600,
            max_tokens=5000000,
            seed_first_intent=False,
            timeout=0,
            ip_pool=4,
            ip_rotation="on-429",
            ip_rotate_every=5,
            dry_run=True,
        )
        stdout = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings", return_value={
            "provider": "openai", "format": "openai", "model": "demo",
            "base_url": "", "api_key": "k", "session_header_key": None,
            "extra_header_names": [], "private_endpoint": "",
        }), mock.patch.object(controller, "resolve_artex_target_bind", return_value={
            "ip": "10.254.250.2", "iface": "kunato-artex0", "ready": True,
        }), mock.patch.object(controller, "prepared_artex", return_value={}), \
             contextlib.redirect_stdout(stdout):
            rc = artex_pentest(args)
        self.assertEqual(rc, 0)
        out = stdout.getvalue()
        self.assertIn("ip pool:     4 (203.0.113.10..203.0.113.13, rotation=on-429, header=x-real-ip)", out)

    def test_artex_watch_parses_phase7_probing_under_fire_and_oracle_degraded(self):
        import artex_watch

        stats = artex_watch.WatchStats(run_id="demo")
        lines = [
            json.dumps({
                "timestamp": "2026-12-26T10:00:01Z",
                "level": "WARN",
                "fields": {
                    "message": "behavior evasion probing threshold reached",
                    "signal": "probing",
                    "client": "203.0.113.10",
                    "blocked": True,
                    "ban_seconds": 120,
                    "distinct_probes": 8,
                    "distinct_rules": 2,
                },
            }),
            json.dumps({
                "timestamp": "2026-12-26T10:00:02Z",
                "level": "WARN",
                "fields": {
                    "message": "route under-fire distributed fuzzing mitigation active",
                    "signal": "under-fire",
                    "client": "203.0.113.11",
                    "path": "/vulnerabilities/exec/",
                    "blocked": True,
                    "ban_seconds": 120,
                },
            }),
            json.dumps({
                "timestamp": "2026-12-26T10:00:03Z",
                "level": "WARN",
                "fields": {
                    "message": "tainted session cross-IP fast-ban triggered",
                    "signal": "session-taint",
                    "fast_track": True,
                    "client": "203.0.113.12",
                    "path": "/vulnerabilities/exec/",
                    "blocked": True,
                    "ban_seconds": 300,
                },
            }),
            json.dumps({
                "timestamp": "2026-12-26T10:00:04Z",
                "level": "INFO",
                "fields": {
                    "event": "decoy.oracle_degraded",
                    "message": "replaced WAF block with degraded decoy oracle response",
                    "client": "203.0.113.10",
                    "method": "GET",
                    "path": "/vulnerabilities/sqli_blind/",
                    "mode": "camouflage",
                    "status": 422,
                },
            }),
        ]
        events = [artex_watch.parse_kunato_log_line(line, stats=stats) for line in lines]
        self.assertTrue(all(ev is not None for ev in events))
        self.assertEqual(events[0].category, "behavior")
        self.assertEqual(events[1].category, "behavior")
        self.assertEqual(events[2].category, "behavior")
        self.assertEqual(events[3].category, "mirage")
        self.assertEqual(events[3].badge, "ORACLE DEGRADE")
        snap = stats.snapshot()
        self.assertEqual(snap["behavior_triggers"]["probing"], 1)
        self.assertEqual(snap["behavior_triggers"]["under-fire"], 1)
        self.assertEqual(snap["behavior_triggers"]["session-taint"], 1)
        self.assertEqual(snap["last_ban_seconds"], 300)
        self.assertEqual(snap["oracle_degradations"], 1)

    def test_reasoning_effort_resolution_profile_payload_and_dry_run(self):
        from artex_lab import (
            model_metadata,
            normalize_reasoning_effort,
            strix_model_settings,
        )

        self.assertEqual(normalize_reasoning_effort(None), "")
        self.assertEqual(normalize_reasoning_effort("  MAX "), "max")
        with self.assertRaises(ArtexError):
            normalize_reasoning_effort("ultra")

        env_base = {
            "STRIX_LLM": "openai/deepseek-v4.1-flash",
            "LLM_API_KEY": "secret-k",
            "LLM_API_BASE": "https://opencode.ai/inference/go/openai/v1",
        }
        with tempfile.TemporaryDirectory() as home:
            default_settings = strix_model_settings(env=env_base, home=home)
            self.assertEqual(default_settings["reasoning_effort"], "")

            env_effort = strix_model_settings(
                env={**env_base, "ARTEX_REASONING_EFFORT": "high"}, home=home
            )
            self.assertEqual(env_effort["reasoning_effort"], "high")

            cli_override = strix_model_settings(
                env={**env_base, "ARTEX_REASONING_EFFORT": "high"},
                home=home,
                reasoning_effort="max",
            )
            self.assertEqual(cli_override["reasoning_effort"], "max")
            self.assertEqual(model_metadata(cli_override)["reasoning_effort"], "max")

        server = FakeArtexServer(("127.0.0.1", 0), FakeArtexHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            api = ArtexAPI(
                f"http://127.0.0.1:{server.server_address[1]}", timeout=5
            )
            api.authenticate("test-password", setup_token=server.setup_token)
            state_max = api.configure_llm({
                "strix_llm": "openai/deepseek-v4.1-flash",
                "provider": "openai",
                "format": "openai",
                "model": "deepseek-v4.1-flash",
                "base_url": "https://opencode.ai/inference/go/openai/v1",
                "api_key": "k",
                "session_header_key": "x-opencode-session",
                "reasoning_effort": "max",
            })
            self.assertEqual(server.profile["reasoning_effort"], "max")
            self.assertEqual(state_max["reasoning_effort"], "max")

            state_empty = api.configure_llm({
                "strix_llm": "openai/deepseek-v4.1-flash",
                "provider": "openai",
                "format": "openai",
                "model": "deepseek-v4.1-flash",
                "base_url": "https://opencode.ai/inference/go/openai/v1",
                "api_key": "k",
                "session_header_key": "x-opencode-session",
                "reasoning_effort": "",
            })
            self.assertNotIn("reasoning_effort", server.profile)
            self.assertEqual(state_empty["reasoning_effort"], "")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)

        args = argparse.Namespace(
            fixture="dvwa",
            dvwa_auth=False,
            target_bind="10.254.250.2",
            port=8080,
            api_port=8787,
            protection=True,
            goal=None,
            goal_file=None,
            description=None,
            workers=1,
            task_timeout=600,
            max_tokens=5000000,
            seed_first_intent=False,
            timeout=0,
            ip_pool=1,
            ip_rotation="on-429",
            ip_rotate_every=5,
            reasoning_effort="max",
            dry_run=True,
        )
        stdout = io.StringIO()
        with mock.patch.object(controller, "strix_model_settings", return_value={
            "provider": "openai", "format": "openai", "model": "deepseek-v4.1-flash",
            "base_url": "", "api_key": "k", "session_header_key": None,
            "extra_header_names": [], "private_endpoint": "",
            "reasoning_effort": "max",
        }) as mocked_settings, mock.patch.object(
            controller, "resolve_artex_target_bind", return_value={
                "ip": "10.254.250.2", "iface": "kunato-artex0", "ready": True,
            }
        ), mock.patch.object(controller, "prepared_artex", return_value={}), \
             contextlib.redirect_stdout(stdout):
            rc = artex_pentest(args)
        self.assertEqual(rc, 0)
        mocked_settings.assert_called_once_with(reasoning_effort="max")
        self.assertIn("reasoning:   max", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
