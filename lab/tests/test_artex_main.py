"""Regressions for the external BaaRai ARTEX main lane."""

import argparse
import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import controller
from artex_lab import (ArtexAPI, ArtexError, target_scope_entry,
                       validate_api_url, validate_target_url)
from controller import (artex_main_task, read_artex_setup_token,
                        read_artex_secret_file)


SETTINGS = {
    "strix_llm": "openai/test-model",
    "provider": "openai",
    "format": "openai",
    "model": "test-model",
    "base_url": "https://llm.example/v1",
    "api_key": "super-secret-key",
    "session_header_key": "x-session-id",
    "extra_header_names": ["x-session-id"],
}


class FakeMainServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.setup_token = "a" * 32
        self.initialized = False
        self.password = None
        self.token = "main-token"
        self.build_commit = "b" * 40
        self.requests = []
        self.tasks = []
        self.task_payload = None
        self.scope_posts = []
        self.init_body = None
        self.profile = None
        self.findings = [{"id": 1}]
        self.report = b"# Report\n"


class FakeMainHandler(BaseHTTPRequestHandler):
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

    def authorized(self):
        return self.headers.get("Authorization") == f"Bearer {self.server.token}"

    def record(self, method, body=None):
        entry = {
            "method": method,
            "path": urlsplit(self.path).path,
            "authorized": self.authorized(),
        }
        if body is not None:
            entry["body"] = body
        self.server.requests.append(entry)

    def do_GET(self):
        self.record("GET")
        path = urlsplit(self.path).path
        if path == "/api/health":
            if self.authorized():
                self.respond_json(200, {
                    "ok": True,
                    "service": "artex",
                    "version": "main-test",
                    "build": {
                        "version": "main-test",
                        "commit": self.server.build_commit,
                        "modified": False,
                    },
                })
            else:
                self.respond_json(200, {"ok": True})
            return
        if path == "/api/auth/status":
            self.respond_json(200, {"initialized": self.server.initialized})
            return
        if not self.authorized():
            self.respond_json(401, {"error": "unauthorized"})
            return
        if path == "/api/version":
            self.respond_json(404, {"error": "not found"})
        elif path == "/api/llm":
            self.respond_json(200, {
                "configured": True,
                "provider": "openai",
                "model": "test-model",
                "base_url": "https://llm.example/v1",
                "key_set": True,
            })
        elif path == "/api/llm/profiles":
            self.respond_json(200, {"profiles": []})
        elif path == "/api/tasks":
            self.respond_json(200, {"tasks": self.server.tasks, "has_more": False})
        elif path == "/api/exploration/findings":
            self.respond_json(200, self.server.findings)
        elif path == "/api/report":
            self.respond_bytes(200, self.server.report)
        elif path == "/api/traffic":
            self.respond_json(200, {"count": 0, "exchanges": []})
        elif path == "/api/traffic/hosts":
            self.respond_json(200, {"hosts": []})
        elif path.startswith("/api/tasks/"):
            rest = path.removeprefix("/api/tasks/").strip("/")
            if rest.endswith("/files"):
                self.respond_json(404, {"error": "not found"})
                return
            task = next((item for item in self.server.tasks
                         if str(item.get("id")) == rest), None)
            if task is None:
                self.respond_json(404, {"error": "not found"})
            else:
                self.respond_json(200, task)
        else:
            self.respond_json(404, {"error": "not found"})

    def do_POST(self):
        body = self.read_json()
        self.record("POST", body)
        path = urlsplit(self.path).path
        if path == "/api/auth/init":
            self.server.init_body = body
            if self.server.initialized:
                self.respond_json(403, {"error": "Password is already set"})
                return
            if body.get("setup_token") != self.server.setup_token:
                self.respond_json(403, {"error": "Invalid setup token"})
                return
            self.server.initialized = True
            self.server.password = body.get("password")
            self.respond_json(200, {"token": self.server.token})
            return
        if path == "/api/auth/login":
            if (not self.server.initialized
                    or body.get("username") != "ARTEX"
                    or body.get("password") != self.server.password):
                self.respond_json(401, {"error": "invalid credentials"})
                return
            self.respond_json(200, {"token": self.server.token})
            return
        if not self.authorized():
            self.respond_json(401, {"error": "unauthorized"})
            return
        if path == "/api/llm/profiles":
            self.server.profile = body
            self.respond_json(200, {"id": 7})
        elif path == "/api/llm/profiles/active":
            self.respond_json(200, {"ok": True})
        elif path == "/api/tasks":
            self.server.task_payload = body
            task_id = str(len(self.server.tasks) + 1)
            task = {
                "id": task_id,
                "status": "done",
                "tokens": {
                    "input_tokens": 20,
                    "output_tokens": 10,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                },
                "findings": 1,
                "goals_met": 1,
                "goals_total": 1,
            }
            self.server.tasks.append(task)
            self.respond_json(201, task)
        elif path.startswith("/api/tasks/") and path.endswith("/scope"):
            task_id = path.split("/")[3]
            self.server.scope_posts.append({"task_id": task_id, "body": body})
            self.respond_json(200, {
                "kind": body.get("kind"),
                "value": body.get("value"),
                "approved_by_operator": True,
            })
        elif path.startswith("/api/tasks/") and path.endswith("/control"):
            task_id = path.split("/")[3]
            task = next((item for item in self.server.tasks
                         if str(item.get("id")) == task_id), None)
            if task is None:
                self.respond_json(404, {"error": "not found"})
                return
            if body.get("action") == "pause":
                task["status"] = "paused"
            self.respond_json(200, {"status": task["status"]})
        else:
            self.respond_json(404, {"error": "not found"})


class ArtexMainAPITests(unittest.TestCase):
    def setUp(self):
        self.server = FakeMainServer(("127.0.0.1", 0), FakeMainHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api = ArtexAPI(
            f"http://127.0.0.1:{self.server.server_address[1]}", timeout=5)

    def test_setup_token_health_scope_and_task_fields(self):
        self.api.wait_healthy(timeout=5)
        self.assertFalse(self.api.auth_status())
        with self.assertRaisesRegex(ArtexError, "setup token"):
            self.api.authenticate("correct-horse-1", setup_token="0" * 32)
        self.assertFalse(self.server.initialized)
        self.api.authenticate("correct-horse-1",
                              setup_token=self.server.setup_token)
        self.assertEqual(self.server.init_body["setup_token"],
                         self.server.setup_token)
        self.assertTrue(self.api.auth_status())
        health = self.api.health()
        self.assertEqual(health["build"]["commit"], self.server.build_commit)
        task = self.api.create_task(
            goal="Inspect the target", description="Lab",
            timeout_seconds=60, worker_count=2,
            seed_first_intent=True, target_gate=True, turbo=False)
        self.assertEqual(task["id"], "1")
        payload = self.server.task_payload
        self.assertIs(payload["target_gate"], True)
        self.assertIs(payload["turbo"], False)
        self.assertIs(payload["seed_first_intent"], True)
        self.assertEqual(payload["worker_count"], 2)
        scope = self.api.add_task_scope(
            "1", "ip", "192.0.2.10", reason="Kunato lab target")
        self.assertTrue(scope["approved_by_operator"])
        self.assertEqual(self.server.scope_posts, [{
            "task_id": "1",
            "body": {
                "kind": "ip",
                "value": "192.0.2.10",
                "reason": "Kunato lab target",
            },
        }])

    def test_evidence_tolerates_the_removed_file_and_version_apis(self):
        self.api.authenticate("correct-horse-1",
                              setup_token=self.server.setup_token)
        self.api.create_task(goal="Inspect", description="Lab")
        with tempfile.TemporaryDirectory() as directory:
            manifest = self.api.collect_evidence(Path(directory) / "api")
        self.assertEqual(manifest["errors"], [])
        self.assertIn("health.json", manifest["files"])
        self.assertNotIn("version.json", manifest["files"])


class ArtexMainValidationTests(unittest.TestCase):
    def test_target_scope_entries(self):
        self.assertEqual(target_scope_entry("http://192.0.2.10:8080/a"),
                         ("ip", "192.0.2.10"))
        self.assertEqual(target_scope_entry("https://app.lab.example/"),
                         ("subdomain", "app.lab.example"))
        self.assertEqual(target_scope_entry("https://example.com/"),
                         ("root_domain", "example.com"))
        with self.assertRaises(ArtexError):
            target_scope_entry("http://single-label/")

    def test_target_url_validation(self):
        self.assertEqual(validate_target_url("http://10.20.30.40:8080"),
                         "http://10.20.30.40:8080")
        for target in (
            "http://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/",
            "http://100.64.0.1/",
            "http://[::1]:8080/",
            "http://user:pass@10.0.0.1/",
            "http://10.0.0.1:0/",
            "ftp://10.0.0.1/",
        ):
            with self.subTest(target=target), self.assertRaises(ArtexError):
                validate_target_url(target)

    def test_api_url_validation(self):
        self.assertEqual(validate_api_url("http://127.0.0.1:8787/"),
                         "http://127.0.0.1:8787")
        for api_url in (
            "127.0.0.1:8787",
            "ftp://127.0.0.1:8787",
            "http://user:pass@127.0.0.1:8787",
            "http://127.0.0.1:8787/?x=1",
            "http://127.0.0.1:0",
        ):
            with self.subTest(api_url=api_url), self.assertRaises(ArtexError):
                validate_api_url(api_url)

    def test_setup_token_file_accepts_a_token_or_a_console_line(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bare = root / "bare"
            bare.write_text(self._token(1))
            bare.chmod(0o600)
            self.assertEqual(read_artex_setup_token(bare), self._token(1))
            console = root / "console"
            console.write_text(
                "2026/12/23 21:00:00 [auth] no admin password is set. "
                f"Setup token for the /setup page: {self._token(2)}\n"
                "2026/12/23 21:01:00 [auth] no admin password is set. "
                f"Setup token for the /setup page: {self._token(3)}\n"
            )
            console.chmod(0o600)
            self.assertEqual(read_artex_setup_token(console), self._token(3))
            invalid = root / "invalid"
            invalid.write_text("not a setup token\n")
            invalid.chmod(0o600)
            with self.assertRaises(ValueError):
                read_artex_setup_token(invalid)

    def test_secret_file_preserves_non_newline_password_whitespace(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "password"
            path.write_text("  secret pass  \n")
            path.chmod(0o600)
            self.assertEqual(
                read_artex_secret_file(path, "password", strip=False),
                "  secret pass  ")

    @staticmethod
    def _token(number):
        return f"{number:032x}"


class ArtexMainLaneTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeMainServer(("127.0.0.1", 0), FakeMainHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.api_url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.setup_token_file = self.root / "setup-token"
        self.setup_token_file.write_text(self.server.setup_token)
        self.setup_token_file.chmod(0o600)

    def make_args(self, **overrides):
        defaults = {
            "api_url": self.api_url,
            "target_url": "http://192.0.2.10:8080",
            "fixture": "posture",
            "goal": "Inspect only {{target}} and report the status.",
            "goal_file": None,
            "description": "Lab",
            "workers": 1,
            "task_timeout": 60,
            "max_tokens": 1_000_000,
            "seed_first_intent": False,
            "timeout": 0,
            "setup_token_file": str(self.setup_token_file),
            "password_file": None,
            "expected_commit": self.server.build_commit,
            "target_gate": True,
            "turbo": False,
            "dry_run": False,
        }
        defaults.update(overrides)
        return argparse.Namespace(**defaults)

    def test_headless_run_bootstraps_and_records_evidence(self):
        work = self.root / "security-lab"
        output = io.StringIO()
        with mock.patch.object(controller, "WORK", work), \
             mock.patch.object(controller, "strix_model_settings",
                               return_value=SETTINGS), \
             contextlib.redirect_stdout(output):
            status = artex_main_task(self.make_args())
        self.assertEqual(status, 0)
        runs = [path for path in work.iterdir() if path.is_dir()]
        self.assertEqual(len(runs), 1)
        run = runs[0]
        result = json.loads((run / "manual" / "artex-main-result.json").read_text())
        self.assertEqual(result["mode"], "artex-main")
        self.assertTrue(result["external_instance"])
        self.assertEqual(result["target"], "http://192.0.2.10:8080")
        self.assertEqual(result["api_build_commit"], self.server.build_commit)
        self.assertTrue(result["commit_verified"])
        self.assertEqual(result["task"]["id"], "1")
        self.assertEqual(result["task"]["status"], "done")
        self.assertEqual(result["task"]["tokens"]["counted"], 30)
        self.assertTrue(result["limits"]["target_gate"])
        self.assertFalse(result["limits"]["turbo"])
        self.assertEqual(result["api_evidence"]["errors"], [])
        self.assertIsNone(result["error"])
        self.assertIsNotNone(result["credentials"])
        self.assertEqual(self.server.profile["name"],
                         f"kunato-lab-strix-model-{run.name}")
        self.assertEqual(self.server.task_payload["target_gate"], True)
        self.assertEqual(self.server.task_payload["turbo"], False)
        self.assertEqual(self.server.scope_posts[0]["body"], {
            "kind": "ip",
            "value": "192.0.2.10",
            "reason": "Kunato lab target for the headless ARTEX main lane",
        })
        credentials = run / "manual" / result["credentials"]
        self.assertTrue(credentials.is_file())
        self.assertEqual(credentials.stat().st_mode & 0o777, 0o600)
        self.assertIn("password:", credentials.read_text())
        self.assertEqual(controller.read_artex_password_file(credentials),
                         self.server.password)
        self.assertNotIn("super-secret-key",
                         (run / "manual" / "artex-main-result.json").read_text())
        self.assertTrue((run / "manual" / "artex-main" / "api" / "tasks.json").is_file())
        self.assertTrue((run / "manual" / "artex-main" / "api" / "health.json").is_file())
        self.assertTrue((run / "manual" / "artex-main" / "task-request.json").is_file())
        evidence_text = "".join(
            path.read_text(errors="replace")
            for path in (run / "manual" / "artex-main" / "api").iterdir()
            if path.is_file()
        )
        self.assertNotIn("super-secret-key", evidence_text)
        self.assertNotIn(self.server.token, evidence_text)
        with contextlib.redirect_stdout(io.StringIO()) as report_output:
            self.assertTrue(controller.render_artex_main_report(run))
        summary = report_output.getvalue()
        self.assertIn("BaaRai ARTEX main external run", summary)
        self.assertIn("Evidence:", summary)

    def test_initialized_instance_uses_password_login(self):
        self.server.initialized = True
        self.server.password = "existing-password"
        password_file = self.root / "password"
        password_file.write_text("existing-password\n")
        password_file.chmod(0o600)
        work = self.root / "security-lab"
        with mock.patch.object(controller, "WORK", work), \
             mock.patch.object(controller, "strix_model_settings",
                               return_value=SETTINGS), \
             contextlib.redirect_stdout(io.StringIO()):
            status = artex_main_task(self.make_args(
                setup_token_file=None, password_file=str(password_file)))
        self.assertEqual(status, 0)
        run = next(path for path in work.iterdir() if path.is_dir())
        result = json.loads((run / "manual" / "artex-main-result.json").read_text())
        self.assertEqual(result["api_auth_mode"], "login")
        self.assertEqual(result["task"]["status"], "done")
        self.assertIsNone(result["credentials"])
        self.assertIsNone(self.server.init_body)

    def test_dry_run_does_not_contact_the_api_or_create_a_run(self):
        work = self.root / "security-lab"
        output = io.StringIO()
        with mock.patch.object(controller, "WORK", work), \
             mock.patch.object(controller, "strix_model_settings",
                               return_value=SETTINGS), \
             contextlib.redirect_stdout(output):
            status = artex_main_task(self.make_args(
                dry_run=True, setup_token_file=None, password_file=None))
        self.assertEqual(status, 0)
        self.assertFalse(work.exists())
        text = output.getvalue()
        self.assertIn("BaaRai ARTEX main dry run", text)
        self.assertIn("target gate: on", text)
        self.assertIn("turbo:       off", text)
        self.assertNotIn("super-secret-key", text)
        self.assertNotIn(self.server.token, text)
        self.assertEqual(self.server.requests, [])

    def test_expected_commit_mismatch_prevents_task_creation(self):
        work = self.root / "security-lab"
        with mock.patch.object(controller, "WORK", work), \
             mock.patch.object(controller, "strix_model_settings",
                               return_value=SETTINGS), \
             contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "does not match"):
                artex_main_task(self.make_args(expected_commit="c" * 40))
        self.assertIsNone(self.server.task_payload)
        self.assertEqual(self.server.scope_posts, [])
        run = next(path for path in work.iterdir() if path.is_dir())
        result = json.loads((run / "manual" / "artex-main-result.json").read_text())
        self.assertEqual(result["status"], 1)
        self.assertIn("does not match", result["error"])
        self.assertIsNone(result["task"])

    def test_invalid_arguments_fail_before_creating_a_run(self):
        work = self.root / "security-lab"
        cases = [
            {"goal": "No placeholder"},
            {"target_url": "http://127.0.0.1:8080"},
            {"api_url": "127.0.0.1:8787"},
            {"expected_commit": "short"},
            {"setup_token_file": None, "password_file": None},
        ]
        with mock.patch.object(controller, "WORK", work), \
             mock.patch.object(controller, "strix_model_settings",
                               return_value=SETTINGS):
            for overrides in cases:
                with self.subTest(overrides=overrides), \
                     self.assertRaises((ValueError, ArtexError)):
                    artex_main_task(self.make_args(**overrides))
        self.assertFalse(work.exists())


if __name__ == "__main__":
    unittest.main()
