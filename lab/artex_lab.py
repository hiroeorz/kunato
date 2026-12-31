"""BaaRai/ARTEX lab helpers: model reuse, API bootstrap, and artifact export."""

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
ARTEX_MIN_GOAL_LEN = 80
SETUP_TOKEN_RE = re.compile(
    r"Setup token for the /setup page:\s*([0-9a-fA-F]{16,128})"
)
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
    "deepseek": "openai",
    "ollama": "ollama",
}
PROVIDER_KEY_ENV = {
    "openai": "OPENAI_API_KEY",
    "openai-responses": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "deepseek": "DEEPSEEK_API_KEY",
    "ollama": None,
}
PROVIDER_DEFAULT_BASE_URL = {
    "deepseek": "https://api.deepseek.com/v1",
}
REASONING_EFFORTS = (
    "none",
    "minimal",
    "low",
    "medium",
    "high",
    "xhigh",
    "max",
)


def normalize_reasoning_effort(value):
    """Validate and normalize an optional reasoning_effort setting."""
    if value is None:
        return ""
    text = str(value).strip().lower()
    if not text:
        return ""
    if text not in REASONING_EFFORTS:
        supported = ", ".join(REASONING_EFFORTS)
        raise ArtexError(
            f"Unsupported reasoning_effort {value!r}; expected one of: {supported}"
        )
    return text


class ArtexError(RuntimeError):
    """Raised when ARTEX configuration or an API call cannot be used."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so bearer tokens are never forwarded cross-origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused ({code})", headers, fp
        )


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


def private_llm_endpoint(base_url):
    """Return host:port if base_url targets a loopback or private endpoint."""
    raw = str(base_url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    host = parsed.hostname.strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_private = host in ("localhost", "host.docker.internal") or host.endswith(".localhost")
    if not is_private:
        try:
            addr = ipaddress.ip_address(host)
            is_private = (
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_unspecified
            )
        except ValueError:
            is_private = False
    if not is_private:
        return ""
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def parse_setup_token(log_text):
    """Extract the one-time /setup token printed to stderr by BaaRai/ARTEX."""
    matches = SETUP_TOKEN_RE.findall(str(log_text or ""))
    return matches[-1] if matches else None


def _strix_provider(strix_llm):
    value = str(strix_llm or "").strip()
    if "/" not in value:
        return ""
    return value.split("/", 1)[0].strip().lower()


def strix_model_settings(env=None, home=None, *, reasoning_effort=None):
    """Resolve the model configured for Strix and map it to a BaaRai/ARTEX profile."""
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    config_values = _strix_config_env(home_dir)
    env_provider = _strix_provider(environ.get("STRIX_LLM"))
    config_provider = _strix_provider(config_values.get("STRIX_LLM"))
    # Avoid leaking credentials, base URLs, or proxy headers across providers
    # when the environment switches STRIX_LLM to a different provider than
    # ~/.strix/cli-config.json.
    if env_provider and config_provider and env_provider != config_provider:
        values = {}
    else:
        values = dict(config_values)
    for key, value in environ.items():
        if value is None:
            continue
        if value == "" and key not in ("LLM_API_KEY", "LLM_API_BASE", "LLM_EXTRA_HEADERS"):
            continue
        values[key] = value
    strix_llm = str(values.get("STRIX_LLM") or "").strip()
    if not strix_llm:
        raise ArtexError(
            "STRIX_LLM is not set and ~/.strix/cli-config.json has no STRIX_LLM value")
    if "/" not in strix_llm:
        raise ArtexError(f"STRIX_LLM must be provider/model, got {strix_llm!r}")
    provider, model = strix_llm.split("/", 1)
    provider = provider.strip().lower()
    model = model.strip()
    if not provider or not model:
        raise ArtexError(f"STRIX_LLM must be provider/model, got {strix_llm!r}")
    artex_format = PROVIDER_FORMATS.get(provider)
    if artex_format is None:
        supported = ", ".join(sorted(PROVIDER_FORMATS))
        raise ArtexError(
            f"Strix provider {provider!r} is not supported by BaaRai/ARTEX; "
            f"supported providers: {supported}")
    api_key = str(values.get("LLM_API_KEY") or "").strip()
    key_env = PROVIDER_KEY_ENV[provider]
    if not api_key and key_env:
        api_key = str(values.get(key_env) or "").strip()
    if not api_key and artex_format != "ollama":
        raise ArtexError(
            "No Strix LLM API key was found (set LLM_API_KEY or configure "
            "~/.strix/cli-config.json)")
    base_url = str(values.get("LLM_API_BASE") or "").strip().rstrip("/")
    if not base_url and provider in PROVIDER_DEFAULT_BASE_URL:
        base_url = PROVIDER_DEFAULT_BASE_URL[provider]
    headers = _extra_headers(str(values.get("LLM_EXTRA_HEADERS") or "").strip())
    session_header = None
    for name in headers:
        if name.lower() == "x-opencode-session":
            session_header = name
            break
    effort_raw = (
        reasoning_effort
        if reasoning_effort is not None
        else values.get("ARTEX_REASONING_EFFORT")
    )
    effort = normalize_reasoning_effort(effort_raw)
    return {
        "strix_llm": strix_llm,
        "provider": provider,
        "format": artex_format,
        "model": model,
        "base_url": base_url,
        "api_key": api_key,
        "session_header_key": session_header,
        "extra_header_names": sorted(headers),
        "private_endpoint": private_llm_endpoint(base_url),
        "reasoning_effort": effort,
    }


def strix_runtime_model_metadata(env=None, home=None, *, reasoning_effort=None):
    """Read safe model/reasoning metadata for Strix runs without restricting providers."""
    environ = os.environ if env is None else env
    home_dir = Path.home() if home is None else Path(home)
    config_values = {}
    top_level_llm = ""
    config_path = home_dir / ".strix" / "cli-config.json"
    if config_path.is_file():
        try:
            data = json.loads(config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict):
            raw_env = data.get("env")
            if isinstance(raw_env, dict):
                config_values = {
                    str(key): str(value)
                    for key, value in raw_env.items()
                    if value is not None
                }
            top_level_llm = str(data.get("llm") or "").strip()
    env_provider = _strix_provider(environ.get("STRIX_LLM"))
    config_provider = _strix_provider(config_values.get("STRIX_LLM") or top_level_llm)
    if env_provider and config_provider and env_provider != config_provider:
        values = {}
    else:
        values = dict(config_values)
    for key, value in environ.items():
        if value is None:
            continue
        if value == "" and key not in ("LLM_API_KEY", "LLM_API_BASE", "LLM_EXTRA_HEADERS"):
            continue
        values[key] = value
    strix_llm = str(values.get("STRIX_LLM") or top_level_llm or "").strip()
    provider = ""
    model = ""
    if "/" in strix_llm:
        provider, model = strix_llm.split("/", 1)
        provider = provider.strip().lower()
        model = model.strip()
    elif strix_llm:
        model = strix_llm
    base_url = str(values.get("LLM_API_BASE") or "").strip().rstrip("/")
    extra_header_names = []
    raw_headers = str(values.get("LLM_EXTRA_HEADERS") or "").strip()
    if raw_headers:
        try:
            parsed = json.loads(raw_headers)
            if isinstance(parsed, dict):
                extra_header_names = sorted(
                    str(k) for k in parsed.keys() if isinstance(k, str)
                )
        except ValueError:
            pass
    effort_raw = (
        reasoning_effort
        if reasoning_effort is not None
        else values.get("STRIX_REASONING_EFFORT")
    )
    effort = normalize_reasoning_effort(effort_raw)
    return {
        "strix_llm": strix_llm or None,
        "provider": provider or None,
        "model": model or None,
        "base_url": base_url,
        "extra_header_names": extra_header_names,
        "reasoning_effort": effort,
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
        "private_endpoint": settings.get("private_endpoint", ""),
        "reasoning_effort": settings.get("reasoning_effort", ""),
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
    """Small client for the BaaRai/ARTEX REST API used by the lab runner."""

    def __init__(self, base_url, *, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.token = None
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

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

    def health(self):
        return self.request("GET", "/api/health")

    def login(self, password, *, username="ARTEX"):
        """Authenticate against an already-initialized ARTEX server."""
        result = self.request(
            "POST", "/api/auth/login",
            {"username": username, "password": password}, auth=False)
        token = result.get("token") if isinstance(result, dict) else None
        if not token:
            raise ArtexError("ARTEX login did not return a token")
        self.token = token
        return token

    def authenticate(self, password, *, username="ARTEX", setup_token=None):
        status = self.request("GET", "/api/auth/status", auth=False)
        initialized = bool(status.get("initialized")) if isinstance(status, dict) else False
        if initialized:
            result = self.request(
                "POST", "/api/auth/login",
                {"username": username, "password": password}, auth=False)
        else:
            token_value = str(setup_token or "").strip()
            if not token_value:
                raise ArtexError(
                    "ARTEX requires a one-time setup token for /api/auth/init")
            try:
                result = self.request(
                    "POST", "/api/auth/init",
                    {"password": password, "setup_token": token_value},
                    auth=False)
            except ArtexError as error:
                if "Password is already set" not in str(error):
                    raise
                result = self.request(
                    "POST", "/api/auth/login",
                    {"username": username, "password": password}, auth=False)
        token = result.get("token") if isinstance(result, dict) else None
        if not token:
            raise ArtexError("ARTEX authentication did not return a token")
        self.token = token
        return token

    def configure_llm(self, settings):
        payload = {
            "name": "kunato-lab-strix-model",
            "format": settings["format"],
            "base_url": settings.get("base_url") or "",
            "model": settings["model"],
            "api_key": settings.get("api_key") or "",
            "session_header_key": settings.get("session_header_key") or "",
        }
        effort = normalize_reasoning_effort(settings.get("reasoning_effort"))
        if effort:
            payload["reasoning_effort"] = effort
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
            "configured": True,
            "provider": active.get("provider"),
            "model": active.get("model"),
            "base_url": active.get("base_url"),
            "key_set": bool(active.get("key_set")),
            "reasoning_effort": active.get("reasoning_effort") or effort,
        }

    def configure_settings(self, *, traffic_capture=None,
                           agent_traffic_binding=None, workers=None):
        payload = {}
        if traffic_capture is not None:
            payload["traffic_capture"] = bool(traffic_capture)
        if agent_traffic_binding is not None:
            payload["agent_traffic_binding"] = bool(agent_traffic_binding)
        if workers is not None:
            if not 1 <= int(workers) <= 50:
                raise ArtexError("ARTEX worker count must be between 1 and 50")
            payload["workers"] = int(workers)
        if not payload:
            return self.request("GET", "/api/settings")
        result = self.request("PUT", "/api/settings", payload)
        if not isinstance(result, dict):
            raise ArtexError("ARTEX settings update returned an unexpected response")
        if traffic_capture is True and not result.get("traffic_capture"):
            raise ArtexError("ARTEX did not enable traffic capture")
        return result

    def enable_traffic_capture(self):
        result = self.configure_settings(
            traffic_capture=True, agent_traffic_binding=True)
        return {
            "traffic_capture": bool(result.get("traffic_capture", True)),
            "agent_traffic_binding": bool(result.get("agent_traffic_binding", True)),
        }

    def list_tasks(self):
        result = self.request("GET", "/api/tasks")
        if not isinstance(result, dict):
            raise ArtexError("ARTEX task list response is not a JSON object")
        items = result.get("tasks")
        if not isinstance(items, list):
            raise ArtexError("ARTEX task list has no task array")
        return items

    def get_task(self, task_id):
        return self.request(
            "GET", f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}")

    def task_egress(self, task_id):
        return self.request(
            "GET", f"/api/tasks/{urllib.parse.quote(str(task_id), safe='')}/egress")

    def task_findings(self, task_id):
        query = urllib.parse.urlencode({"task": str(task_id)})
        return self.request("GET", f"/api/exploration/findings?{query}")

    def task_report(self, task_id):
        query = urllib.parse.urlencode({"task": str(task_id)})
        return self.request("GET", f"/api/report?{query}", raw=True)

    def task_files(self, task_id):
        query = urllib.parse.urlencode({"path": f"tasks/{task_id}"})
        return self.request("GET", f"/api/workspace/list?{query}")

    def task_activity(self, task_id, *, since=0, batch_size=500, max_items=10000):
        """Fetch persisted activity items (thinking, text, tool calls) for replay."""
        items = []
        cursor = int(since or 0)
        while len(items) < max_items:
            remaining = min(batch_size, max_items - len(items))
            query = urllib.parse.urlencode({
                "task": str(task_id),
                "since": str(cursor),
                "limit": str(remaining),
            })
            payload = self.request("GET", f"/api/exploration/activity?{query}")
            if not isinstance(payload, dict):
                break
            batch = payload.get("items")
            if not isinstance(batch, list) or not batch:
                break
            items.extend(batch)
            next_cursor = payload.get("cursor")
            if isinstance(next_cursor, int) and next_cursor > cursor:
                cursor = next_cursor
            else:
                last_seq = batch[-1].get("seq") if isinstance(batch[-1], dict) else None
                if isinstance(last_seq, int) and last_seq > cursor:
                    cursor = last_seq
                else:
                    break
            if len(batch) < remaining:
                break
        return {"items": items, "cursor": cursor}

    def add_task_scope(self, task_id, *, kind, value, reason="Kunato lab target"):
        if not str(kind).strip() or not str(value).strip():
            raise ArtexError("ARTEX task scope kind and value must not be empty")
        task = urllib.parse.quote(str(task_id), safe="")
        return self.request(
            "POST",
            f"/api/tasks/{task}/scope",
            {"kind": str(kind), "value": str(value), "reason": str(reason)},
        )

    def create_task(self, *, goal, description, timeout_seconds=0,
                    seed_first_intent=False, turbo=True, target_gate=False,
                    name=None):
        stripped_goal = str(goal).strip()
        if not stripped_goal:
            raise ArtexError("ARTEX task goal must not be empty")
        if ("[targetless]" not in stripped_goal
                and len(stripped_goal) < ARTEX_MIN_GOAL_LEN):
            raise ArtexError(
                f"ARTEX task goal must be at least {ARTEX_MIN_GOAL_LEN} characters "
                "(BaaRai/ARTEX goal gate)")
        if not str(description).strip():
            raise ArtexError("ARTEX task description must not be empty")
        if timeout_seconds < 0:
            raise ArtexError("ARTEX task timeout must not be negative")
        payload = {
            "description": description,
            "goal": stripped_goal,
            "timeout_seconds": timeout_seconds,
            "turbo": bool(turbo),
        }
        if name:
            payload["name"] = str(name)
        if target_gate is not None:
            payload["target_gate"] = bool(target_gate)
        if seed_first_intent:
            payload["seed_first_intent"] = True
        result = self.request("POST", "/api/tasks", payload)
        if not isinstance(result, dict) or not result.get("id"):
            raise ArtexError("ARTEX task creation did not return a task id")
        return result

    def task_snapshot(self, task_id):
        task = self.get_task(task_id)
        if isinstance(task, dict) and str(task.get("id")) == str(task_id):
            return task
        for item in self.list_tasks():
            if str(item.get("id")) == str(task_id):
                return item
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
            ("health.json", "/api/health"),
            ("llm.json", "/api/llm"),
            ("llm-profiles.json", "/api/llm/profiles"),
            ("settings.json", "/api/settings"),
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
                save_json(f"task-{task_id}-egress.json", self.task_egress(task_id))
            except ArtexError as error:
                manifest["errors"].append(str(error))
            try:
                save_json(f"task-{task_id}-files.json", self.task_files(task_id))
            except ArtexError as error:
                manifest["errors"].append(str(error))
            try:
                save_json(f"task-{task_id}-activity.json",
                          self.task_activity(task_id))
            except ArtexError as error:
                manifest["errors"].append(str(error))
            manifest["tasks"].append(entry)

        if manifest["errors"]:
            save_json("errors.json", manifest["errors"])
        return manifest
