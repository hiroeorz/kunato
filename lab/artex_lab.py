"""ARTEX lab helpers: model reuse, API bootstrap, and artifact export."""

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TERMINAL_STATUSES = {"done", "failed", "timeout"}
TASK_TOKEN_FIELDS = (
    "input_tokens",
    "output_tokens",
    "cache_read_tokens",
    "cache_write_tokens",
)
PROVIDER_FORMATS = {
    "openai": "openai",
    "openai-responses": "openai-responses",
    "anthropic": "anthropic",
    "gemini": "gemini",
    "google": "gemini",
}
PROVIDER_KEY_ENV = {
    "openai": "OPENAI_API_KEY",
    "openai-responses": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
    "google": "GEMINI_API_KEY",
}

BLOCKED_TARGET_PREFIXES = tuple(ipaddress.ip_network(prefix) for prefix in (
    "0.0.0.0/8",
    "100.64.0.0/10",
    "fd7a:115c:a1e0::/48",
))
BLOCKED_TARGET_ADDRESSES = frozenset(ipaddress.ip_address(address) for address in (
    "100.100.100.200",
    "168.63.129.16",
    "169.254.169.254",
    "fd00:ec2::254",
    "fd00:ec2::23",
    "fd20:ce::254",
))
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


class ArtexError(RuntimeError):
    """Raised when ARTEX configuration or an API call cannot be used."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so a bearer token cannot leak to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp)


def validate_api_url(value):
    """Return a normalized ARTEX API base URL or raise an ArtexError."""
    raw = str(value or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as error:
        raise ArtexError("ARTEX API URL is not valid") from error
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ArtexError("ARTEX API URL must be an http:// or https:// URL")
    if parsed.username is not None or parsed.password is not None:
        raise ArtexError("ARTEX API URL must not embed credentials")
    if parsed.query or parsed.fragment:
        raise ArtexError("ARTEX API URL must not include a query or fragment")
    if not parsed.hostname:
        raise ArtexError("ARTEX API URL has no host")
    if port is not None and not 1 <= port <= 65535:
        raise ArtexError("ARTEX API URL port must be between 1 and 65535")
    return raw.rstrip("/")


def _blocked_target_address(addr):
    candidates = [addr]
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            candidates.append(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            candidates.append(addr.sixtofour)
        if addr in NAT64_PREFIX:
            candidates.append(ipaddress.IPv4Address(addr.packed[-4:]))
    for candidate in candidates:
        if (candidate.is_loopback or candidate.is_link_local
                or candidate.is_unspecified or candidate.is_multicast):
            return True
        if candidate in BLOCKED_TARGET_ADDRESSES:
            return True
        for prefix in BLOCKED_TARGET_PREFIXES:
            if candidate.version == prefix.version and candidate in prefix:
                return True
    return False


def validate_target_url(value):
    """Validate a lab target URL that will be put in an agent task goal."""
    raw = str(value or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as error:
        raise ArtexError("ARTEX target URL is not valid") from error
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ArtexError("ARTEX target URL must be an http:// or https:// URL with a host")
    if parsed.username is not None or parsed.password is not None:
        raise ArtexError("ARTEX target URL must not embed credentials")
    host = parsed.hostname.strip().lower().rstrip(".")
    if not host:
        raise ArtexError("ARTEX target URL has no host")
    if port is not None and not 1 <= port <= 65535:
        raise ArtexError("ARTEX target URL port must be between 1 and 65535")
    if host == "localhost" or host.endswith(".localhost"):
        raise ArtexError("ARTEX target URL must not use a loopback hostname")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if _blocked_target_address(address):
            raise ArtexError(
                "ARTEX target URL must not use a loopback, link-local, metadata, "
                "management, unspecified, or multicast address")
    return raw


def target_scope_entry(target_url):
    """Return the BaaRai ARTEX task-scope kind and value for a target URL."""
    try:
        parsed = urllib.parse.urlsplit(str(target_url).strip())
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError as error:
        raise ArtexError("ARTEX target URL is not valid") from error
    if not host:
        raise ArtexError("ARTEX target URL has no host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return "ip", str(address)
    if "." not in host:
        raise ArtexError(
            "ARTEX target URL must use a literal IP or a fully qualified domain name")
    kind = "subdomain" if len(host.split(".")) > 2 else "root_domain"
    return kind, host


def _strix_config_env(home):
    config = Path(home) / ".strix" / "cli-config.json"
    if not config.is_file():
        return {}
    try:
        data = json.loads(config.read_text())
    except (OSError, ValueError) as error:
        raise ArtexError(f"Cannot read Strix CLI configuration {config}: {error}") from error
    env = data.get("env") if isinstance(data, dict) else None
    if not isinstance(env, dict):
        return {}
    return {str(key): str(value) for key, value in env.items() if value is not None}


def _extra_headers(value):
    if not value:
        return {}
    try:
        headers = json.loads(value)
    except (TypeError, ValueError) as error:
        raise ArtexError("LLM_EXTRA_HEADERS must be a JSON object") from error
    if (not isinstance(headers, dict)
            or any(not isinstance(key, str) or not isinstance(item, str)
                   for key, item in headers.items())):
        raise ArtexError("LLM_EXTRA_HEADERS must map header names to string values")
    return headers


def strix_model_settings(env=None, home=None):
    """Resolve the model configured for Strix and map it to an ARTEX profile."""
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    values = _strix_config_env(home_dir)
    values.update({key: value for key, value in environ.items() if value not in (None, "")})
    strix_llm = str(values.get("STRIX_LLM") or "").strip()
    if not strix_llm:
        raise ArtexError(
            "STRIX_LLM is not set and ~/.strix/cli-config.json has no STRIX_LLM value")
    if "/" not in strix_llm:
        raise ArtexError(f"STRIX_LLM must be provider/model, got {strix_llm!r}")
    provider, model = strix_llm.split("/", 1)
    provider = provider.strip()
    model = model.strip()
    if not provider or not model:
        raise ArtexError(f"STRIX_LLM must be provider/model, got {strix_llm!r}")
    artex_format = PROVIDER_FORMATS.get(provider)
    if artex_format is None:
        supported = ", ".join(sorted(PROVIDER_FORMATS))
        raise ArtexError(
            f"Strix provider {provider!r} cannot be mapped to an ARTEX LLM profile; "
            f"supported providers: {supported}")
    api_key = str(values.get("LLM_API_KEY") or "").strip()
    if not api_key:
        api_key = str(values.get(PROVIDER_KEY_ENV[provider]) or "").strip()
    if not api_key:
        raise ArtexError(
            "No Strix LLM API key was found (set LLM_API_KEY or configure "
            "~/.strix/cli-config.json)")
    base_url = str(values.get("LLM_API_BASE") or "").strip().rstrip("/")
    headers = _extra_headers(str(values.get("LLM_EXTRA_HEADERS") or "").strip())
    session_header = None
    for name in headers:
        if name.lower() == "x-opencode-session":
            session_header = name
            break
    return {
        "strix_llm": strix_llm,
        "provider": provider,
        "format": artex_format,
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
        "session_header_key": session_header,
        "extra_header_names": sorted(headers),
    }


def model_metadata(settings):
    """Return the model fields that are safe to write into run evidence."""
    return {
        "strix_llm": settings.get("strix_llm"),
        "provider": settings.get("provider"),
        "format": settings.get("format"),
        "model": settings.get("model"),
        "base_url": settings.get("base_url"),
        "session_header_key": settings.get("session_header_key"),
        "extra_header_names": settings.get("extra_header_names", []),
    }


def task_token_usage(task):
    """Return the task's token categories and the UI's input+output total."""
    tokens = task.get("tokens") if isinstance(task, dict) else None
    if not isinstance(tokens, dict):
        tokens = {}
    usage = {}
    for field in TASK_TOKEN_FIELDS:
        try:
            usage[field] = max(0, int(tokens.get(field) or 0))
        except (TypeError, ValueError):
            usage[field] = 0
    usage["counted"] = usage["input_tokens"] + usage["output_tokens"]
    return usage


def _write_private(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as target:
        target.write(data)


def _write_json(path, value):
    _write_private(path, (json.dumps(value, indent=2) + "\n").encode())


class ArtexAPI:
    """Small client for the ARTEX REST API used by the lab runner."""

    def __init__(self, base_url, *, timeout=15):
        self.base_url = validate_api_url(base_url)
        self.timeout = timeout
        self.token = None
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(self, method, path, payload=None, *, auth=True, raw=False):
        if not path.startswith("/"):
            raise ArtexError("ARTEX API paths must start with /")
        headers = {"Accept": "application/json", "User-Agent": "kunato-lab/1.0"}
        data = None
        if auth:
            if not self.token:
                raise ArtexError("ARTEX API request needs an authenticated session")
            headers["Authorization"] = "Bearer " + self.token
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as error:
            detail = error.read(2048).decode("utf-8", "replace")[:500]
            raise ArtexError(
                f"{method} {path} returned HTTP {error.code}: {detail}") from error
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ArtexError(f"{method} {path} failed: {error}") from error
        if raw:
            return body
        if not body:
            return None
        try:
            return json.loads(body)
        except ValueError as error:
            raise ArtexError(f"{method} {path} returned invalid JSON") from error

    def wait_healthy(self, *, timeout=120, interval=0.5):
        deadline = time.monotonic() + timeout
        last = "no response"
        while True:
            try:
                with self._opener.open(
                        self.base_url + "/api/health", timeout=self.timeout) as response:
                    if response.status == 200:
                        data = json.loads(response.read())
                        if isinstance(data, dict) and data.get("ok") is True:
                            return
                        last = f"unexpected health response: {data!r}"
                    else:
                        last = f"HTTP {response.status}"
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as error:
                last = str(error)
            if time.monotonic() >= deadline:
                raise ArtexError(
                    f"ARTEX did not become healthy within {timeout}s: {last}")
            time.sleep(interval)

    def auth_status(self):
        status = self.request("GET", "/api/auth/status", auth=False)
        if not isinstance(status, dict) or "initialized" not in status:
            raise ArtexError("ARTEX auth status response has no initialized field")
        return bool(status.get("initialized"))

    def authenticate(self, password, *, username="ARTEX", setup_token=None):
        if self.auth_status():
            result = self.request(
                "POST", "/api/auth/login",
                {"username": username, "password": password}, auth=False)
        else:
            payload = {"password": password}
            if setup_token is not None:
                if not str(setup_token).strip():
                    raise ArtexError("ARTEX setup token must not be empty")
                payload["setup_token"] = str(setup_token)
            try:
                result = self.request(
                    "POST", "/api/auth/init", payload, auth=False)
            except ArtexError as error:
                if "HTTP 403" not in str(error):
                    raise
                try:
                    result = self.request(
                        "POST", "/api/auth/login",
                        {"username": username, "password": password}, auth=False)
                except ArtexError:
                    if setup_token is not None:
                        raise ArtexError(
                            "ARTEX initial setup was refused; check the setup token") from error
                    raise
        token = result.get("token") if isinstance(result, dict) else None
        if not token:
            raise ArtexError("ARTEX authentication did not return a token")
        self.token = token
        return token

    def health(self):
        health = self.request("GET", "/api/health")
        if not isinstance(health, dict):
            raise ArtexError("ARTEX health response is not a JSON object")
        return health

    def configure_llm(self, settings, *, name="kunato-lab-strix-model"):
        if not str(name).strip():
            raise ArtexError("ARTEX LLM profile name must not be empty")
        payload = {
            "name": str(name),
            "format": settings["format"],
            "base_url": settings.get("base_url") or "",
            "model": settings["model"],
            "api_key": settings["api_key"],
            "session_header_key": settings.get("session_header_key") or "",
        }
        saved = self.request("POST", "/api/llm/profiles", payload)
        profile_id = saved.get("id") if isinstance(saved, dict) else None
        if not isinstance(profile_id, int) or profile_id <= 0:
            raise ArtexError("ARTEX did not return the new LLM profile id")
        self.request("POST", "/api/llm/profiles/active", {"id": profile_id})
        active = self.request("GET", "/api/llm")
        if not isinstance(active, dict) or not active.get("configured"):
            raise ArtexError("ARTEX did not activate the lab LLM profile")
        return {
            "profile_id": profile_id,
            "profile_name": str(name),
            "configured": True,
            "provider": active.get("provider"),
            "model": active.get("model"),
            "base_url": active.get("base_url"),
            "key_set": bool(active.get("key_set")),
        }

    def enable_traffic_capture(self):
        """Enable traffic capture; the lab lane leaves this off because the
        recording proxy's SSRF guard blocks the sandbox-subnet target relay."""
        result = self.request("PUT", "/api/settings", {"traffic_capture": True})
        if not isinstance(result, dict) or not result.get("traffic_capture"):
            raise ArtexError("ARTEX did not enable traffic capture")
        return {"traffic_capture": True}

    def list_tasks(self):
        tasks = []
        page = 1
        while True:
            result = self.request(
                "GET", f"/api/tasks?limit=200&page={page}")
            if not isinstance(result, dict):
                raise ArtexError("ARTEX task list response is not a JSON object")
            items = result.get("tasks")
            if not isinstance(items, list):
                raise ArtexError("ARTEX task list has no task array")
            tasks.extend(items)
            if not result.get("has_more"):
                return tasks
            page += 1
            if page > 50:
                raise ArtexError("ARTEX task list pagination did not finish")

    def get_task(self, task_id):
        return self.request(
            "GET", f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}")

    def task_findings(self, task_id):
        query = urllib.parse.urlencode({"task": str(task_id)})
        return self.request("GET", f"/api/exploration/findings?{query}")

    def task_report(self, task_id):
        query = urllib.parse.urlencode({"task": str(task_id)})
        return self.request("GET", f"/api/report?{query}", raw=True)

    def task_files(self, task_id):
        return self.request(
            "GET",
            f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}"
            "/files?path=.",
        )

    def add_task_scope(self, task_id, kind, value, *, reason=""):
        if not str(kind).strip() or not str(value).strip():
            raise ArtexError("ARTEX task scope kind and value must not be empty")
        task = urllib.parse.quote(str(task_id), safe="")
        return self.request(
            "POST", f"/api/tasks/{task}/scope",
            {"kind": str(kind), "value": str(value), "reason": str(reason)})

    def create_task(self, *, goal, description, timeout_seconds=0, worker_count=1,
                    seed_first_intent=False, target_gate=None, turbo=None):
        if not str(goal).strip():
            raise ArtexError("ARTEX task goal must not be empty")
        if not str(description).strip():
            raise ArtexError("ARTEX task description must not be empty")
        if timeout_seconds < 0:
            raise ArtexError("ARTEX task timeout must not be negative")
        if not 0 <= worker_count <= 50:
            raise ArtexError("ARTEX worker count must be between 0 and 50")
        payload = {
            "description": description,
            "goal": goal,
            "timeout_seconds": timeout_seconds,
            "worker_count": worker_count,
        }
        if seed_first_intent:
            payload["seed_first_intent"] = True
        if target_gate is not None:
            payload["target_gate"] = bool(target_gate)
        if turbo is not None:
            payload["turbo"] = bool(turbo)
        result = self.request("POST", "/api/tasks", payload)
        if not isinstance(result, dict) or not result.get("id"):
            raise ArtexError("ARTEX task creation did not return a task id")
        return result

    def task_snapshot(self, task_id):
        for task in self.list_tasks():
            if str(task.get("id")) == str(task_id):
                return task
        raise ArtexError(f"ARTEX task {task_id} was not found")

    def pause_task(self, task_id):
        task = urllib.parse.quote(str(task_id), safe="")
        return self.request(
            "POST", f"/api/tasks/{task}/control", {"action": "pause"})

    def supervise_task(self, task_id, *, max_tokens=0, wall_timeout=0,
                       poll_interval=3.0, on_progress=None):
        """Wait for a task or stop it when a token or wall-clock limit is hit."""
        if max_tokens < 0:
            raise ArtexError("ARTEX token budget must not be negative")
        if wall_timeout < 0:
            raise ArtexError("ARTEX wall-clock timeout must not be negative")
        deadline = time.monotonic() + wall_timeout if wall_timeout > 0 else None

        def pause_at_limit(reason):
            try:
                self.pause_task(task_id)
            except ArtexError:
                latest = self.task_snapshot(task_id)
                status = str(latest.get("status") or "")
                if status in TERMINAL_STATUSES:
                    return {
                        "task": latest,
                        "status": status,
                        "stop_reason": "terminal",
                        "tokens": task_token_usage(latest),
                    }
                if status == "paused":
                    return {
                        "task": latest,
                        "status": status,
                        "stop_reason": "paused",
                        "tokens": task_token_usage(latest),
                    }
                raise
            latest = self.task_snapshot(task_id)
            return {
                "task": latest,
                "status": str(latest.get("status") or "paused"),
                "stop_reason": reason,
                "tokens": task_token_usage(latest),
            }

        while True:
            task = self.task_snapshot(task_id)
            usage = task_token_usage(task)
            if on_progress is not None:
                on_progress(task, usage)
            status = str(task.get("status") or "")
            if status in TERMINAL_STATUSES:
                return {
                    "task": task,
                    "status": status,
                    "stop_reason": "terminal",
                    "tokens": usage,
                }
            if status == "paused":
                return {
                    "task": task,
                    "status": status,
                    "stop_reason": "paused",
                    "tokens": usage,
                }
            if max_tokens and usage["counted"] >= max_tokens:
                return pause_at_limit("token_budget")
            if deadline is not None and time.monotonic() >= deadline:
                return pause_at_limit("wall_clock_timeout")
            time.sleep(poll_interval)

    def wait_for_task(self, task_id, *, timeout=0, interval=2.0):
        deadline = time.monotonic() + timeout if timeout > 0 else None
        while True:
            task = self.get_task(task_id)
            status = task.get("status") if isinstance(task, dict) else None
            if status in TERMINAL_STATUSES:
                return task, "terminal"
            if deadline is not None and time.monotonic() >= deadline:
                return task, "timeout"
            time.sleep(interval)

    def pause_active_tasks(self):
        tasks = self.list_tasks()
        ids = [
            str(task["id"]) for task in tasks
            if task.get("id")
            and task.get("status") not in TERMINAL_STATUSES
            and not task.get("paused")
        ]
        results = []
        for index in range(0, len(ids), 100):
            result = self.request(
                "POST", "/api/tasks/control/batch",
                {"task_ids": ids[index:index + 100], "action": "pause"})
            if isinstance(result, dict) and isinstance(result.get("items"), list):
                results.extend(result["items"])
        return results

    def collect_evidence(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        directory.chmod(0o700)
        manifest = {"tasks": [], "files": [], "errors": []}

        def save_json(name, value):
            path = directory / name
            _write_json(path, value)
            manifest["files"].append(name)

        def save_bytes(name, value):
            path = directory / name
            _write_private(path, value)
            manifest["files"].append(name)

        for name, endpoint in (
            ("version.json", "/api/version"),
            ("health.json", "/api/health"),
            ("llm.json", "/api/llm"),
        ):
            try:
                save_json(name, self.request("GET", endpoint))
            except ArtexError as error:
                if not (name == "version.json" and "HTTP 404" in str(error)):
                    manifest["errors"].append(str(error))
        try:
            save_json("llm-profiles.json", self.request("GET", "/api/llm/profiles"))
        except ArtexError as error:
            manifest["errors"].append(str(error))
        for name, endpoint in (
            ("traffic.json", "/api/traffic?page=0&size=200"),
            ("traffic-hosts.json", "/api/traffic/hosts"),
        ):
            try:
                save_json(name, self.request("GET", endpoint))
            except ArtexError as error:
                manifest["errors"].append(str(error))
        try:
            tasks = self.list_tasks()
            save_json("tasks.json", tasks)
        except ArtexError as error:
            manifest["errors"].append(str(error))
            tasks = []

        for task in tasks:
            task_id = str(task.get("id", ""))
            if not re.fullmatch(r"[0-9]+", task_id):
                manifest["errors"].append(f"ignored task with invalid id {task_id!r}")
                continue
            entry = {
                "id": task_id,
                "status": task.get("status"),
                "findings": None,
                "report": None,
            }
            try:
                save_json(f"task-{task_id}.json", self.get_task(task_id))
            except ArtexError as error:
                manifest["errors"].append(str(error))
            try:
                findings = self.task_findings(task_id)
                save_json(f"task-{task_id}-findings.json", findings)
                if isinstance(findings, list):
                    entry["findings"] = len(findings)
            except ArtexError as error:
                manifest["errors"].append(str(error))
            try:
                report = self.task_report(task_id)
                report_name = f"task-{task_id}-report.md"
                save_bytes(report_name, report)
                entry["report"] = report_name
            except ArtexError as error:
                manifest["errors"].append(str(error))
            try:
                save_json(f"task-{task_id}-files.json", self.task_files(task_id))
            except ArtexError as error:
                if "HTTP 404" not in str(error):
                    manifest["errors"].append(str(error))
            manifest["tasks"].append(entry)

        if manifest["errors"]:
            save_json("errors.json", manifest["errors"])
        return manifest
