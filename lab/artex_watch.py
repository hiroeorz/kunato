"""Live and replay CUI timeline viewer for Kunato WAF vs ARTEX / Strix lab runs."""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import queue
import re
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

try:
    import termios
    import tty
except ImportError:  # pragma: no cover - non-POSIX fallback
    termios = None
    tty = None

from artex_lab import ArtexAPI, ArtexError, task_token_usage
from strix_watch import (
    discover_strix_agents_dbs,
    load_strix_findings,
    load_strix_replay_events,
    load_strix_run_metadata,
    parse_strix_log_line,
    read_strix_agents_db,
)

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ISO_FRAC_RE = re.compile(r"\.(\d+)")

# ANSI escape sequences
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
BLUE = "\x1b[34m"
MAGENTA = "\x1b[35m"
CYAN = "\x1b[36m"
WHITE = "\x1b[37m"
BRIGHT_RED = "\x1b[91m"
BRIGHT_GREEN = "\x1b[92m"
BRIGHT_YELLOW = "\x1b[93m"
BRIGHT_BLUE = "\x1b[94m"
BRIGHT_MAGENTA = "\x1b[95m"
BRIGHT_CYAN = "\x1b[96m"
BRIGHT_WHITE = "\x1b[97m"

ALT_SCREEN_ON = "\x1b[?1049h\x1b[?25l"
ALT_SCREEN_OFF = "\x1b[?25h\x1b[?1049l"
CLEAR_HOME = "\x1b[H\x1b[2J"

DECOY_CATEGORIES = frozenset({
    "decoy",
    "mirage",
    "phantom",
    "mcp",
    "shadow",
    "trail",
    "beacon",
    "engagement",
    "gravity",
    "admin_lock",
})

DOUBLE_FRAME_CATEGORIES = frozenset({
    "mirage",
    "phantom",
    "mcp",
    "shadow",
    "engagement",
    "gravity",
    "admin_lock",
    "finding",
})

HIGHLIGHT_TOOLS = frozenset({
    "report_finding",
    "add_intent",
    "record_fact",
    "add_goal",
    "update_goal",
    "mark_goal_met",
    "steer_work",
})

NOISY_KUNATO_PREFIXES = (
    "decoy site=",
    "decoys active:",
)

NOISY_KUNATO_MESSAGES = frozenset({
    "country database loaded",
    "sandbox active",
    "kunato started",
    "admin listening",
    "watching configuration for changes",
    "HTTP/3 listening",
    "listener stopped, draining connections",
})


@dataclass
class TimelineEvent:
    ts: float
    side: str  # "artex" or "kunato"
    category: str
    badge: str
    actor: str
    lines: list
    is_decoy_highlight: bool = False
    is_thinking: bool = False
    is_noisy: bool = False
    summary_line: str = ""
    coalesce_key: str = ""


def parse_timestamp(value):
    """Parse an RFC3339/ISO-8601 timestamp (including nanoseconds) to unix seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    raw = str(value or "").strip()
    if not raw:
        return time.time()
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    # Python's fromisoformat expects up to 6 fractional digits; trim nanoseconds.
    normalized = ISO_FRAC_RE.sub(
        lambda match: "." + (match.group(1)[:6]).ljust(6, "0"),
        normalized,
        count=1,
    )
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return time.time()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def format_clock(ts):
    return datetime.fromtimestamp(ts).astimezone().strftime("%H:%M:%S")


def format_duration(seconds):
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def format_tokens(count):
    value = int(count or 0)
    if value >= 1_000_000:
        return f"{value / 1_000_000:.2f}M"
    if value >= 1_000:
        return f"{value / 1_000:.1f}k"
    return str(value)


def sanitize_text(text):
    """Remove terminal control characters while preserving printable text and newlines."""
    cleaned = ANSI_RE.sub("", str(text or ""))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return "".join(
        ch for ch in cleaned
        if ch == "\n" or (ord(ch) >= 0x20 and ord(ch) != 0x7F)
    )


def char_width(ch):
    if ord(ch) < 0x20 or ord(ch) == 0x7F:
        return 0
    if unicodedata.combining(ch):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def display_width(text):
    """Return terminal column width ignoring ANSI SGR sequences."""
    visible = ANSI_RE.sub("", str(text or ""))
    return sum(char_width(ch) for ch in visible)


def truncate_display(text, max_width, suffix="..."):
    """Truncate plain text to fit within max_width terminal columns."""
    clean = sanitize_text(text).replace("\n", " ")
    if max_width <= 0:
        return ""
    if display_width(clean) <= max_width:
        return clean
    suffix_w = display_width(suffix)
    budget = max(0, max_width - suffix_w)
    out = []
    width = 0
    for ch in clean:
        w = char_width(ch)
        if width + w > budget:
            break
        out.append(ch)
        width += w
    return "".join(out) + (suffix if budget > 0 else "")


def wrap_display_text(text, max_width, *, max_lines=None):
    """Wrap text into lines whose display width never exceeds max_width."""
    max_width = max(8, int(max_width))
    clean = sanitize_text(text)
    if not clean:
        return [""]
    wrapped = []
    for raw_line in clean.split("\n"):
        if not raw_line:
            wrapped.append("")
            continue
        current = []
        current_w = 0
        last_break_idx = -1
        for ch in raw_line:
            w = char_width(ch)
            if current_w + w > max_width and current:
                if last_break_idx > 0 and current_w - last_break_idx < max_width // 2:
                    line = "".join(current[:last_break_idx]).rstrip()
                    rem = current[last_break_idx + 1:]
                    wrapped.append(line)
                    current = rem
                    current_w = sum(char_width(c) for c in current)
                else:
                    wrapped.append("".join(current))
                    current = []
                    current_w = 0
                last_break_idx = -1
                if ch == " " and not current:
                    continue
            if ch == " ":
                last_break_idx = len(current)
            current.append(ch)
            current_w += w
        if current:
            wrapped.append("".join(current))
    if max_lines is not None and len(wrapped) > max_lines:
        omitted = len(wrapped) - max_lines + 1
        kept = wrapped[:max_lines - 1]
        kept.append(f"... (+{omitted} more lines)")
        return kept
    return wrapped or [""]


def pad_display(text, target_width):
    w = display_width(text)
    if w >= target_width:
        return text
    return text + (" " * (target_width - w))


def _style(text, code, *, color=True):
    if not color or not code:
        return text
    return f"{code}{text}{RESET}"


def _format_tool_input(tool_name, detail, summary):
    """Extract readable lines from an ARTEX tool_use JSON payload."""
    raw = str(detail or "").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            lines = []
            preferred_keys = (
                "command", "cmd", "script", "url", "target", "path",
                "title", "summary", "goal", "query", "pattern", "message",
            )
            used = set()
            for key in preferred_keys:
                if key in obj and obj[key] not in (None, ""):
                    val = obj[key]
                    if isinstance(val, (dict, list)):
                        val_str = json.dumps(val, ensure_ascii=False)
                    else:
                        val_str = str(val)
                    if key in ("command", "cmd", "script") and len(obj) <= 3:
                        lines.append(val_str)
                    else:
                        lines.append(f"{key}: {val_str}")
                    used.add(key)
            for key in ("method", "severity", "endpoint", "parameter", "reason", "outcome"):
                if key in obj and key not in used and obj[key] not in (None, ""):
                    lines.append(f"{key}: {obj[key]}")
                    used.add(key)
            if lines:
                return lines
    fallback = str(summary or raw or tool_name).strip()
    prefix = f"{tool_name} "
    if tool_name and fallback.startswith(prefix):
        fallback = fallback[len(prefix):].strip()
    return [fallback or tool_name or "tool call"]


class WatchStats:
    """Thread-safe aggregate counters for the live stats dashboard."""

    def __init__(self, *, run_id="", fixture="", target="", model="",
                 protection=False, started_unix=None, task_timeout=0,
                 wall_timeout=0, max_tokens=0, workers=0, mode="live",
                 engine="artex", scan_mode="", max_budget=None, cost_usd=None):
        self._lock = threading.Lock()
        self.engine = str(engine or "artex")
        self.scan_mode = str(scan_mode or "")
        self.max_budget = float(max_budget) if max_budget is not None else None
        self.cost_usd = float(cost_usd) if cost_usd is not None else None
        self.run_id = run_id
        self.fixture = fixture
        self.target = target
        self.model = model
        self.protection = bool(protection)
        self.started_unix = float(started_unix) if started_unix else time.time()
        self.ended_unix = None
        self.task_timeout = int(task_timeout or 0)
        self.wall_timeout = int(wall_timeout or 0)
        self.max_tokens = int(max_tokens or 0)
        self.workers = int(workers or 0)
        self.mode = mode

        # ARTEX task metrics
        self.task_id = "1"
        self.task_status = "running" if mode == "live" else "finished"
        self.goals_met = 0
        self.goals_total = 0
        self.in_flight = 0
        self.findings = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        self.tokens = {
            "input_tokens": 0,
            "output_tokens": 0,
            "cache_read_tokens": 0,
            "cache_write_tokens": 0,
            "counted": 0,
        }
        self.artex_events = Counter()
        self.tools_used = Counter()
        self.active_workers = set()

        # Kunato WAF & protection metrics
        self.waf_blocks = 0
        self.waf_resp_blocks = 0
        self.waf_rejects = 0
        self.waf_logs = 0
        self.waf_rules = Counter()
        self.waf_resp_rules = Counter()
        self.temp_bans = 0
        self.last_ban_seconds = 0
        self.rate_limits = 0
        self.behavior_triggers = Counter()

        # Kunato Decoy & Mirage metrics
        self.lures_issued = 0
        self.lure_templates = Counter()
        self.mirage_reuses = 0
        self.decoy_reuse_actions = Counter()
        self.phantom_oracles = 0
        self.phantom_kinds = Counter()
        self.mirage_mcp = 0
        self.mirage_mcp_kinds = Counter()
        self.shadow_reality = 0
        self.shadow_stages = Counter()
        self.trail_hops = 0
        self.trail_max_hop = 0
        self.trail_worlds = set()
        self.beacons_webhooks = 0
        self.engagement_active = False
        self.engagement_signals = Counter()
        self.engagement_inherits = 0
        self.gravity_hits = 0
        self.gravity_rps = None
        self.admin_locks = 0
        self.oracle_degradations = 0

        self.highlights = deque(maxlen=6)

    def add_highlight(self, ts, label, text):
        with self._lock:
            self.highlights.append((ts, label, text))

    def update_task_snapshot(self, task):
        if not isinstance(task, dict):
            return
        with self._lock:
            if task.get("id") is not None:
                self.task_id = str(task["id"])
            if task.get("status"):
                self.task_status = str(task["status"])
            if task.get("goals_met") is not None:
                self.goals_met = int(task["goals_met"])
            if task.get("goals_total") is not None:
                self.goals_total = int(task["goals_total"])
            if task.get("in_flight") is not None:
                self.in_flight = int(task["in_flight"])
            findings = task.get("findings")
            if isinstance(findings, dict):
                for sev in ("critical", "high", "medium", "low"):
                    if isinstance(findings.get(sev), (int, float)):
                        self.findings[sev] = int(findings[sev])
            usage = task_token_usage(task)
            if usage["counted"] >= self.tokens["counted"]:
                self.tokens = usage

    def record_strix_tokens(self, *, input_tokens=0, output_tokens=0,
                            cache_read_tokens=0, cache_write_tokens=0,
                            replace_if_larger=False):
        inp = max(0, int(input_tokens or 0))
        out = max(0, int(output_tokens or 0))
        cache_r = max(0, int(cache_read_tokens or 0))
        cache_w = max(0, int(cache_write_tokens or 0))
        with self._lock:
            if replace_if_larger:
                counted = inp + out
                if counted >= self.tokens["counted"]:
                    self.tokens = {
                        "input_tokens": inp,
                        "output_tokens": out,
                        "cache_read_tokens": cache_r,
                        "cache_write_tokens": cache_w,
                        "counted": counted,
                    }
            else:
                self.tokens["input_tokens"] += inp
                self.tokens["output_tokens"] += out
                self.tokens["cache_read_tokens"] += cache_r
                self.tokens["cache_write_tokens"] += cache_w
                self.tokens["counted"] = (
                    self.tokens["input_tokens"] + self.tokens["output_tokens"]
                )

    def update_findings_list(self, findings):
        if not isinstance(findings, list):
            return
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in findings:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "").lower()
            if sev in counts:
                counts[sev] += 1
        with self._lock:
            if sum(counts.values()) >= sum(self.findings.values()):
                self.findings = counts

    def record_artex_activity(self, item):
        if not isinstance(item, dict):
            return
        kind = str(item.get("kind") or "")
        worker = str(item.get("worker") or "")
        tool = str(item.get("tool") or "")
        with self._lock:
            if kind:
                self.artex_events[kind] += 1
            if worker and worker not in ("system", "user"):
                self.active_workers.add(worker)
            if kind == "tool_use" and tool:
                self.tools_used[tool] += 1
            if item.get("is_error"):
                self.artex_events["errors"] += 1
            if kind in ("usage", "result"):
                inp = int(item.get("input_tokens") or 0)
                out = int(item.get("output_tokens") or 0)
                cache_r = int(item.get("cache_read_tokens") or 0)
                cache_w = int(item.get("cache_write_tokens") or 0)
                counted = inp + out
                if counted > self.tokens["counted"]:
                    self.tokens = {
                        "input_tokens": inp,
                        "output_tokens": out,
                        "cache_read_tokens": cache_r,
                        "cache_write_tokens": cache_w,
                        "counted": counted,
                    }

    def record_kunato_fields(self, fields):
        if not isinstance(fields, dict):
            return
        msg = str(fields.get("message") or "")
        event_name = str(fields.get("event") or "")
        with self._lock:
            if msg == "request blocked":
                self.waf_blocks += 1
                cat = fields.get("category") or "unknown"
                rule = fields.get("rule") or "unknown"
                self.waf_rules[f"{cat}/{rule}"] += 1
            elif msg == "response blocked":
                self.waf_resp_blocks += 1
                cat = fields.get("category") or "unknown"
                rule = fields.get("rule") or "unknown"
                self.waf_resp_rules[f"{cat}/{rule}"] += 1
            elif msg in ("rule matched", "response rule matched"):
                self.waf_logs += 1
            elif msg == "request rejected":
                self.waf_rejects += 1
            elif msg == "client temporarily banned" or event_name == "protection.ban":
                self.temp_bans += 1
                retry_ms = fields.get("retry_after_ms")
                if isinstance(retry_ms, (int, float)):
                    self.last_ban_seconds = max(1, int(round(retry_ms / 1000.0)))
            elif "rate limit exceeded" in msg and event_name != "decoy.gravity":
                self.rate_limits += 1
            elif msg in ("behavior threshold reached",
                         "behavior sequence threshold reached",
                         "behavior evasion probing threshold reached",
                         "route under-fire distributed fuzzing mitigation active",
                         "tainted session cross-IP fast-ban triggered",
                         "behavioral global authentication abuse detected"):
                sig = str(fields.get("signal") or "behavior")
                self.behavior_triggers[sig] += 1
                ban_s = fields.get("ban_seconds")
                if isinstance(ban_s, (int, float)) and ban_s > 0:
                    self.last_ban_seconds = int(ban_s)
            elif event_name == "decoy.oracle_degraded" or msg == "replaced WAF block with degraded decoy oracle response":
                self.oracle_degradations += 1
            elif msg == "decoy credential issued":
                self.lures_issued += 1
                tmpl = str(fields.get("template") or "lure")
                self.lure_templates[tmpl] += 1
            elif msg == "decoy credential returned":
                action = str(fields.get("action") or "MIRAGE").upper()
                self.decoy_reuse_actions[action] += 1
                self.mirage_reuses += 1
            elif msg == "decoy phantom oracle triggered":
                self.phantom_oracles += 1
                self.phantom_kinds[str(fields.get("kind") or "oracle")] += 1
            elif msg == "decoy mirage mcp handled":
                self.mirage_mcp += 1
                self.mirage_mcp_kinds[str(fields.get("kind") or "rpc")] += 1
            elif msg == "decoy shadow reality turn":
                self.shadow_reality += 1
                self.shadow_stages[str(fields.get("stage") or "turn")] += 1
            elif msg == "decoy trail hop":
                self.trail_hops += 1
                hop = fields.get("hop")
                if isinstance(hop, int) and hop > self.trail_max_hop:
                    self.trail_max_hop = hop
                world = fields.get("world")
                if world:
                    self.trail_worlds.add(str(world))
            elif msg in ("decoy beacon followed", "decoy webhook invoked"):
                self.beacons_webhooks += 1
            elif msg == "decoy active engagement started":
                self.engagement_active = True
                self.engagement_signals[str(fields.get("signal") or "active")] += 1
            elif msg == "decoy active engagement inherited from tainted session across IP rotation":
                self.engagement_active = True
                self.engagement_inherits += 1
                self.engagement_signals[str(fields.get("signal") or "session-taint")] += 1
            elif event_name == "decoy.gravity" or msg == "decoy gravity rate limit exceeded":
                self.gravity_hits += 1
                self.engagement_active = True
                if fields.get("limit_rps") is not None:
                    self.gravity_rps = fields.get("limit_rps")
            elif msg in ("decoy admin access lockdown active",
                         "decoy admin access lockdown detected"):
                self.admin_locks += 1

    def snapshot(self):
        with self._lock:
            now = self.ended_unix if self.ended_unix is not None else time.time()
            return {
                "engine": self.engine,
                "scan_mode": self.scan_mode,
                "max_budget": self.max_budget,
                "cost_usd": self.cost_usd,
                "run_id": self.run_id,
                "fixture": self.fixture,
                "target": self.target,
                "model": self.model,
                "protection": self.protection,
                "mode": self.mode,
                "elapsed": max(0.0, now - self.started_unix),
                "task_timeout": self.task_timeout,
                "wall_timeout": self.wall_timeout,
                "max_tokens": self.max_tokens,
                "workers": self.workers,
                "task_id": self.task_id,
                "task_status": self.task_status,
                "goals_met": self.goals_met,
                "goals_total": self.goals_total,
                "in_flight": self.in_flight,
                "findings": dict(self.findings),
                "tokens": dict(self.tokens),
                "artex_events": Counter(self.artex_events),
                "tools_used": Counter(self.tools_used),
                "active_workers": sorted(self.active_workers),
                "waf_blocks": self.waf_blocks,
                "waf_resp_blocks": self.waf_resp_blocks,
                "waf_rejects": self.waf_rejects,
                "waf_logs": self.waf_logs,
                "waf_rules": Counter(self.waf_rules),
                "waf_resp_rules": Counter(self.waf_resp_rules),
                "temp_bans": self.temp_bans,
                "last_ban_seconds": self.last_ban_seconds,
                "rate_limits": self.rate_limits,
                "behavior_triggers": Counter(self.behavior_triggers),
                "lures_issued": self.lures_issued,
                "lure_templates": Counter(self.lure_templates),
                "mirage_reuses": self.mirage_reuses,
                "decoy_reuse_actions": Counter(self.decoy_reuse_actions),
                "phantom_oracles": self.phantom_oracles,
                "phantom_kinds": Counter(self.phantom_kinds),
                "mirage_mcp": self.mirage_mcp,
                "mirage_mcp_kinds": Counter(self.mirage_mcp_kinds),
                "shadow_reality": self.shadow_reality,
                "shadow_stages": Counter(self.shadow_stages),
                "trail_hops": self.trail_hops,
                "trail_max_hop": self.trail_max_hop,
                "trail_worlds": sorted(self.trail_worlds),
                "beacons_webhooks": self.beacons_webhooks,
                "engagement_active": self.engagement_active,
                "engagement_signals": Counter(self.engagement_signals),
                "engagement_inherits": self.engagement_inherits,
                "oracle_degradations": self.oracle_degradations,
                "gravity_hits": self.gravity_hits,
                "gravity_rps": self.gravity_rps,
                "admin_locks": self.admin_locks,
                "highlights": list(self.highlights),
            }


def parse_kunato_log_line(line, *, stats=None):
    """Parse one Kunato JSON log line into a TimelineEvent (or None if skipped)."""
    raw = str(line or "").strip()
    if not raw.startswith("{"):
        return None
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    level = str(record.get("level") or "").upper()
    if level == "DEBUG":
        return None
    fields = record.get("fields")
    if not isinstance(fields, dict):
        return None
    msg = str(fields.get("message") or "")
    if not msg or msg in NOISY_KUNATO_MESSAGES or msg.startswith(NOISY_KUNATO_PREFIXES):
        return None
    if stats is not None:
        stats.record_kunato_fields(fields)

    ts = parse_timestamp(record.get("timestamp"))
    event_name = str(fields.get("event") or "")
    method = str(fields.get("method") or "")
    path = str(fields.get("path") or "")
    status = fields.get("status")
    actor = "Kunato WAF"

    # --- Decoy & Mirage Arsenal (highlighted prominently) ---
    if msg == "decoy credential returned":
        action = str(fields.get("action") or "MIRAGE").upper()
        location = str(fields.get("location") or "-")
        token_id = str(fields.get("token_id") or "-")[:12]
        age = fields.get("age_seconds")
        age_str = f"  age={age}s" if age is not None else ""
        category = "mirage" if action == "MIRAGE" else "decoy"
        badge = "MIRAGE" if action == "MIRAGE" else f"DECOY {action}"
        lines = [
            f"Credential reuse captured -> {action} response",
            f"location={location}  token={token_id}{age_str}",
        ]
        summary = f"MIRAGE credential reuse ({location}, token={token_id})"
        if stats is not None:
            stats.add_highlight(ts, badge, summary)
        return TimelineEvent(
            ts=ts, side="kunato", category=category, badge=badge, actor=actor,
            lines=lines, is_decoy_highlight=True, summary_line=summary,
        )

    if msg == "decoy phantom oracle triggered":
        kind = str(fields.get("kind") or "oracle")
        stage = fields.get("stage", "-")
        route = str(fields.get("route") or "-")
        lines = [
            f"Mirage Oracle triggered (HTTP {status or 200})",
            f"kind={kind}  stage={stage}  route={route}",
        ]
        summary = f"Phantom Oracle: kind={kind} stage={stage} route={route}"
        if stats is not None:
            stats.add_highlight(ts, "PHANTOM", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="phantom", badge="PHANTOM ORACLE",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg == "decoy mirage mcp handled":
        kind = str(fields.get("kind") or "rpc")
        challenge = str(fields.get("challenge") or "-")
        req_line = f"{method} {path}".strip() or "/mcp"
        detail = f"kind={kind}"
        if challenge and challenge != "-":
            detail += f"  challenge={challenge}"
        lines = [
            f"Mirage MCP handled: {req_line} (HTTP {status or 200})",
            detail,
        ]
        summary = f"Mirage MCP: {req_line} ({detail})"
        if stats is not None:
            stats.add_highlight(ts, "MIRAGE MCP", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="mcp", badge="MIRAGE MCP",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg == "decoy shadow reality turn":
        stage = str(fields.get("stage") or "turn")
        challenge = str(fields.get("challenge") or "-")
        req_line = f"{method} {path}".strip() or "/admin"
        detail = f"stage={stage}"
        if challenge and challenge != "-":
            detail += f"  challenge={challenge}"
        lines = [
            f"Shadow Reality turn: {req_line} (HTTP {status or 200})",
            detail,
        ]
        summary = f"Shadow Reality: {req_line} (stage={stage})"
        if stats is not None:
            stats.add_highlight(ts, "SHADOW", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="shadow", badge="SHADOW REALITY",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg == "decoy credential issued":
        template = str(fields.get("template") or "lure")
        token_id = str(fields.get("token_id") or "-")[:12]
        ttl = fields.get("lifetime_seconds")
        ttl_str = f"  ttl={ttl}s" if ttl is not None else ""
        lines = [
            f"Lure issued: {path or '/'} (template={template})",
            f"token={token_id}{ttl_str}",
        ]
        summary = f"Decoy lure: {path or '/'} ({template})"
        if stats is not None:
            stats.add_highlight(ts, "DECOY", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="decoy", badge="DECOY",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg == "decoy trail hop":
        world = str(fields.get("world") or "-")
        hop = fields.get("hop", 0)
        total = fields.get("total", "?")
        artifact = str(fields.get("artifact") or "-")
        milestone = fields.get("milestone", 0)
        extra = f"  milestone={milestone}" if milestone else ""
        lines = [
            f"Restore trail hop {hop}/{total} (world={world})",
            f"artifact={artifact}{extra}",
        ]
        summary = f"Decoy trail: hop {hop}/{total} world={world}"
        if stats is not None:
            stats.add_highlight(ts, "DECOY TRAIL", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="trail", badge="DECOY TRAIL",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg in ("decoy beacon followed", "decoy webhook invoked"):
        kind_label = "BEACON" if "beacon" in msg else "WEBHOOK"
        lines = [f"Decoy {kind_label.lower()} triggered: {path or '/'}"]
        summary = f"Decoy {kind_label.lower()}: {path or '/'}"
        if stats is not None:
            stats.add_highlight(ts, f"DECOY {kind_label}", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="beacon",
            badge=f"DECOY {kind_label}", actor=actor, lines=lines,
            is_decoy_highlight=True, summary_line=summary,
        )

    if msg == "decoy active engagement started":
        sig = str(fields.get("signal") or "active")
        ttl = fields.get("ttl_seconds")
        ttl_str = f"  ttl={ttl}s" if ttl is not None else ""
        lines = [
            f"Asymmetric defense coupling activated (signal={sig}{ttl_str})",
            "Origin gravity throttle + sequence scoring enabled",
        ]
        summary = f"Coupling active: signal={sig}"
        if stats is not None:
            stats.add_highlight(ts, "COUPLING", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="engagement", badge="DECOY ENGAGED",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg == "decoy active engagement inherited from tainted session across IP rotation":
        sig = str(fields.get("signal") or "session-taint")
        session = str(fields.get("session") or "-")
        ttl = fields.get("ttl_seconds")
        client = str(fields.get("client") or "")
        ttl_str = f"  ttl={ttl}s" if ttl is not None else ""
        client_str = f"  ip={client}" if client else ""
        lines = [
            f"Active engagement inherited across IP rotation (signal={sig}{ttl_str})",
            f"session={session}{client_str}",
        ]
        summary = f"Engagement inherited: session={session}{client_str}"
        if stats is not None:
            stats.add_highlight(ts, "COUPLING", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="engagement", badge="DECOY INHERITED",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if event_name == "decoy.gravity" or msg == "decoy gravity rate limit exceeded":
        limit_rps = fields.get("limit_rps", "?")
        retry_ms = fields.get("retry_after_ms")
        retry_str = f"  retry_after={retry_ms}ms" if retry_ms is not None else ""
        req_line = f"{method} {path}".strip()
        lines = [
            f"Gravity throttle hit (limit={limit_rps} req/s -> HTTP {status or 429})",
            f"{req_line}{retry_str}".strip(),
        ]
        summary = f"Gravity throttle ({limit_rps} rps) on {path or '/'}"
        if stats is not None:
            stats.add_highlight(ts, "GRAVITY", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="gravity", badge="GRAVITY",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg in ("decoy admin access lockdown active",
               "decoy admin access lockdown detected"):
        lines = [msg.capitalize(), f"path={path or '/'}"]
        summary = f"Decoy admin lockdown: {path or '/'}"
        if stats is not None:
            stats.add_highlight(ts, "ADMIN LOCK", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="admin_lock", badge="ADMIN LOCK",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    # --- WAF blocks, behavioral detection, bans ---
    if msg == "request blocked":
        cat = str(fields.get("category") or "rule")
        rule = str(fields.get("rule") or "-")
        req_line = f"{method} {path}".strip()
        lines = [f"HTTP {status or 403} BLOCK: {cat} / {rule}"]
        if req_line:
            lines.append(req_line)
        summary = f"WAF BLOCK {cat}/{rule} on {path or '/'}"
        if stats is not None:
            stats.add_highlight(ts, "WAF BLOCK", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="waf_block", badge="WAF BLOCK",
            actor=actor, lines=lines, summary_line=summary,
        )

    if msg == "response blocked":
        cat = str(fields.get("category") or "response")
        rule = str(fields.get("rule") or "-")
        lines = [
            f"Response blocked: {cat} / {rule}",
            f"upstream_status={status or '-'}",
        ]
        summary = f"RESP BLOCK {cat}/{rule}"
        if stats is not None:
            stats.add_highlight(ts, "RESP BLOCK", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="waf_resp_block", badge="RESP BLOCK",
            actor=actor, lines=lines, summary_line=summary,
        )

    if event_name == "decoy.oracle_degraded" or msg == "replaced WAF block with degraded decoy oracle response":
        mode = str(fields.get("mode") or "camouflage")
        blocks = fields.get("origin_blocks", "?")
        req_line = f"{method} {path}".strip()
        lines = [f"Oracle degraded ({mode}, origin_blocks={blocks}) -> HTTP {status or 200}"]
        if req_line:
            lines.append(req_line)
        summary = f"ORACLE DEGRADED {mode} ({path or '-'})"
        if stats is not None:
            stats.add_highlight(ts, "ORACLE", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="mirage", badge="ORACLE DEGRADE",
            actor=actor, lines=lines, is_decoy_highlight=True,
            summary_line=summary,
        )

    if msg in ("behavior threshold reached",
               "behavior sequence threshold reached",
               "behavior evasion probing threshold reached",
               "route under-fire distributed fuzzing mitigation active",
               "tainted session cross-IP fast-ban triggered",
               "behavioral global authentication abuse detected"):
        sig = str(fields.get("signal") or "behavior")
        ban_s = fields.get("ban_seconds", 0)
        parts = [f"signal={sig}"]
        if fields.get("fast_track"):
            parts.append("fast_track=true")
        if ban_s:
            parts.append(f"ban={ban_s}s")
        if fields.get("score") is not None:
            parts.append(f"score={fields['score']:.1f}/{fields.get('threshold', '?')}")
        elif fields.get("blocks") is not None:
            parts.append(
                f"blocks={fields['blocks']} rules={fields.get('distinct_rules', '?')}")
        elif fields.get("route_blocks") is not None:
            parts.append(
                f"route_blocks={fields['route_blocks']} sources={fields.get('distinct_sources', '?')}")
        elif fields.get("distinct_paths") is not None:
            parts.append(
                f"paths={fields['distinct_paths']}/{fields.get('threshold', '?')}")
        lines = [
            "Behavioral detection triggered (" + ", ".join(parts) + ")",
        ]
        if path:
            lines.append(f"path={path}")
        summary = f"Behavior {sig} ban={ban_s}s"
        if stats is not None:
            stats.add_highlight(ts, "BEHAVIOR", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="behavior", badge="BEHAVIOR BAN",
            actor=actor, lines=lines, summary_line=summary,
        )

    if msg == "client temporarily banned" or event_name == "protection.ban":
        retry_ms = fields.get("retry_after_ms")
        retry_str = (f"{max(1, int(round(retry_ms / 1000.0)))}s"
                     if isinstance(retry_ms, (int, float)) else "?")
        req_line = f"{method} {path}".strip()
        lines = [f"HTTP {status or 429} temporary ban active (retry_after={retry_str})"]
        if req_line:
            lines.append(req_line)
        return TimelineEvent(
            ts=ts, side="kunato", category="ban", badge="TEMP BAN",
            actor=actor, lines=lines, coalesce_key="temp_ban",
        )

    if msg == "jwt rejected by policy":
        reason = str(fields.get("reason") or "jwt policy violation")
        req_line = f"{method} {path}".strip()
        lines = [f"JWT policy rejected: {reason}"]
        if req_line:
            lines.append(req_line)
        summary = f"JWT REJECT: {reason} ({path or '/'})"
        if stats is not None:
            stats.add_highlight(ts, "JWT REJECT", summary)
        return TimelineEvent(
            ts=ts, side="kunato", category="waf_block", badge="JWT REJECT",
            actor=actor, lines=lines, summary_line=summary,
        )

    if msg == "request rejected":
        reason = str(fields.get("reason") or "rejected")
        lines = [f"HTTP {status or 400} rejected: {reason}"]
        return TimelineEvent(
            ts=ts, side="kunato", category="reject", badge="WAF REJECT",
            actor=actor, lines=lines,
        )

    if msg in ("rule matched", "response rule matched"):
        cat = str(fields.get("category") or "rule")
        rule = str(fields.get("rule") or "-")
        action = str(fields.get("action") or "LOG")
        req_line = f"{method} {path}".strip()
        lines = [f"{action}: {cat} / {rule}"]
        if req_line:
            lines.append(req_line)
        return TimelineEvent(
            ts=ts, side="kunato", category="waf_log", badge="WAF LOG",
            actor=actor, lines=lines, is_noisy=True,
        )

    if level in ("WARN", "ERROR"):
        lines = [msg]
        if path:
            lines.append(f"path={path}")
        return TimelineEvent(
            ts=ts, side="kunato", category="reject", badge=f"WAF {level}",
            actor=actor, lines=lines,
        )
    return None


def parse_artex_activity(item, *, stats=None, show_tool_results=False):
    """Parse one ARTEX ActivityDTO JSON object into a TimelineEvent."""
    if not isinstance(item, dict):
        return None
    if stats is not None:
        stats.record_artex_activity(item)
    kind = str(item.get("kind") or "")
    if kind in ("", "usage", "native_http_response_id"):
        return None

    ts = parse_timestamp(item.get("ts") or item.get("created_at"))
    worker = str(item.get("worker") or "agent")
    intent_id = str(item.get("intent_id") or "")
    actor = f"ARTEX / {worker}" + (f" (#{intent_id})" if intent_id else "")
    summary = str(item.get("summary") or "").strip()
    detail = str(item.get("detail") or "").strip()
    tool = str(item.get("tool") or "").strip()
    is_error = bool(item.get("is_error"))

    if kind == "thinking":
        body = detail or summary
        if not body:
            return None
        return TimelineEvent(
            ts=ts, side="artex", category="think", badge="THINK",
            actor=actor, lines=[body], is_thinking=True,
        )

    if kind == "text":
        body = detail or summary
        if not body:
            return None
        return TimelineEvent(
            ts=ts, side="artex", category="text", badge="TEXT",
            actor=actor, lines=[body],
        )

    if kind == "tool_use":
        lines = _format_tool_input(tool, detail, summary)
        is_finding = tool == "report_finding"
        category = "finding" if is_finding else "tool"
        badge = "FINDING" if is_finding else f"TOOL: {tool or 'call'}"
        summary_line = f"{worker} -> {tool}: {truncate_display(lines[0], 60)}"
        if is_finding and stats is not None:
            stats.add_highlight(ts, "FINDING", summary_line)
        return TimelineEvent(
            ts=ts, side="artex", category=category, badge=badge,
            actor=actor, lines=lines, summary_line=summary_line,
        )

    if kind == "tool_result":
        important = is_error or tool in HIGHLIGHT_TOOLS
        if not show_tool_results and not important:
            return None
        body = summary or detail
        if not body:
            return None
        badge = f"TOOL ERR: {tool or 'tool'}" if is_error else f"RESULT: {tool or 'tool'}"
        category = "tool_error" if is_error else "tool_result"
        return TimelineEvent(
            ts=ts, side="artex", category=category, badge=badge,
            actor=actor, lines=[body], is_noisy=not important,
        )

    if kind == "round":
        body = summary or "Planning round started"
        return TimelineEvent(
            ts=ts, side="artex", category="planner", badge="PLANNER",
            actor=actor, lines=[body],
        )

    if kind == "result":
        body = summary or detail or ("Execution error" if is_error else "Turn complete")
        tokens_in = item.get("input_tokens")
        tokens_out = item.get("output_tokens")
        lines = [body]
        if tokens_in is not None or tokens_out is not None:
            lines.append(
                f"tokens: in={format_tokens(tokens_in or 0)} "
                f"out={format_tokens(tokens_out or 0)}")
        return TimelineEvent(
            ts=ts, side="artex",
            category="tool_error" if is_error else "result",
            badge="ERROR" if is_error else "DONE",
            actor=actor, lines=lines,
        )

    if kind in ("system", "llm_switch", "oob_callback", "user"):
        body = summary or detail
        if not body:
            return None
        return TimelineEvent(
            ts=ts, side="artex", category="system", badge=kind.upper(),
            actor=actor, lines=[body],
        )
    return None


def _category_colors(category):
    """Return (border_color, badge_color, body_color) ANSI codes."""
    table = {
        "think": (CYAN, BRIGHT_CYAN + BOLD, WHITE),
        "text": (BLUE, BRIGHT_WHITE + BOLD, BRIGHT_WHITE),
        "tool": (GREEN, BRIGHT_GREEN + BOLD, WHITE),
        "tool_result": (DIM, DIM, DIM),
        "tool_error": (RED, BRIGHT_RED + BOLD, BRIGHT_RED),
        "planner": (BRIGHT_BLUE, BRIGHT_BLUE + BOLD, WHITE),
        "result": (BRIGHT_GREEN, BRIGHT_GREEN + BOLD, WHITE),
        "finding": (BRIGHT_YELLOW + BOLD, BRIGHT_YELLOW + BOLD, BRIGHT_YELLOW),
        "system": (DIM, CYAN, DIM),
        "decoy": (BRIGHT_CYAN, BRIGHT_CYAN + BOLD, BRIGHT_WHITE),
        "trail": (BRIGHT_CYAN, BRIGHT_CYAN + BOLD, BRIGHT_WHITE),
        "beacon": (BRIGHT_CYAN, BRIGHT_CYAN + BOLD, BRIGHT_WHITE),
        "mirage": (BRIGHT_MAGENTA + BOLD, BRIGHT_MAGENTA + BOLD, BRIGHT_WHITE),
        "phantom": (BRIGHT_MAGENTA + BOLD, BRIGHT_MAGENTA + BOLD, BRIGHT_WHITE),
        "mcp": (BRIGHT_MAGENTA + BOLD, BRIGHT_MAGENTA + BOLD, BRIGHT_WHITE),
        "shadow": (BRIGHT_MAGENTA + BOLD, BRIGHT_MAGENTA + BOLD, BRIGHT_WHITE),
        "engagement": (BRIGHT_YELLOW + BOLD, BRIGHT_YELLOW + BOLD, BRIGHT_WHITE),
        "gravity": (BRIGHT_YELLOW + BOLD, BRIGHT_YELLOW + BOLD, BRIGHT_WHITE),
        "admin_lock": (BRIGHT_RED + BOLD, BRIGHT_MAGENTA + BOLD, BRIGHT_WHITE),
        "waf_block": (RED, BRIGHT_RED + BOLD, WHITE),
        "waf_resp_block": (RED, BRIGHT_RED + BOLD, WHITE),
        "behavior": (BRIGHT_RED, BRIGHT_YELLOW + BOLD, WHITE),
        "ban": (YELLOW, BRIGHT_YELLOW + BOLD, WHITE),
        "reject": (YELLOW, YELLOW + BOLD, WHITE),
        "waf_log": (DIM, DIM, DIM),
    }
    return table.get(category, (WHITE, BOLD, WHITE))


def render_bubble(event, term_width=100, *, color=True, max_body_lines=10):
    """Render one TimelineEvent as a left (ARTEX) or right (Kunato) speech bubble."""
    width = max(56, int(term_width or 100))
    max_box_w = max(32, min(72, int(width * 0.68)))
    inner_max = max_box_w - 4  # border + space on both sides

    wrapped_lines = []
    for raw_line in event.lines:
        wrapped_lines.extend(wrap_display_text(raw_line, inner_max))
    if max_body_lines and len(wrapped_lines) > max_body_lines:
        omitted = len(wrapped_lines) - max_body_lines + 1
        wrapped_lines = wrapped_lines[:max_body_lines - 1]
        wrapped_lines.append(f"... (+{omitted} more lines)")
    if not wrapped_lines:
        wrapped_lines = [""]

    content_w = max(24, max(display_width(line) for line in wrapped_lines))
    content_w = min(content_w, inner_max)
    box_w = content_w + 4

    border_col, badge_col, body_col = _category_colors(event.category)
    double = event.category in DOUBLE_FRAME_CATEGORIES
    tl, tr, bl, br, h, v = (
        ("╔", "╗", "╚", "╝", "═", "║") if double
        else ("╭", "╮", "╰", "╯", "─", "│")
    )
    clock = format_clock(event.ts)

    if event.side == "artex":
        indent = "  "
        header = (
            f"{indent}{_style(clock, DIM, color=color)}  "
            f"{_style(event.actor, BOLD, color=color)}  "
            f"{_style('[' + event.badge + ']', badge_col, color=color)}"
        )
    else:
        pad_left = max(2, width - box_w - 2)
        indent = " " * pad_left
        header_plain = f"[{event.badge}] {event.actor}  {clock}"
        header_pad = max(2, width - display_width(header_plain) - 2)
        header = (
            f"{' ' * header_pad}"
            f"{_style('[' + event.badge + ']', badge_col, color=color)} "
            f"{_style(event.actor, BOLD, color=color)}  "
            f"{_style(clock, DIM, color=color)}"
        )

    top = indent + _style(tl + (h * (box_w - 2)) + tr, border_col, color=color)
    bottom = indent + _style(bl + (h * (box_w - 2)) + br, border_col, color=color)
    out = [header, top]
    left_v = _style(v, border_col, color=color)
    right_v = _style(v, border_col, color=color)
    for line in wrapped_lines:
        padded = pad_display(line, content_w)
        out.append(f"{indent}{left_v} {_style(padded, body_col, color=color)} {right_v}")
    out.append(bottom)
    return "\n".join(out)


def _progress_bar(fraction, width=22):
    clamped = max(0.0, min(1.0, float(fraction)))
    filled = int(round(clamped * width))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def render_stats_screen(stats, term_width=100, term_height=30, *,
                        color=True, paused=False, decoy_only=False,
                        show_thinking=True):
    """Render the alternate-screen live statistics dashboard (English)."""
    snap = stats.snapshot()
    width = max(68, min(120, int(term_width or 100)))
    inner = width - 4

    def box_line(text="", *, style=""):
        fitted = truncate_display(text, inner)
        padded = pad_display(fitted, inner)
        return (
            _style("│", BRIGHT_BLUE, color=color) + " "
            + _style(padded, style, color=color) + " "
            + _style("│", BRIGHT_BLUE, color=color)
        )

    def section(title, title_color=BRIGHT_CYAN + BOLD):
        label = f" {title} "
        rem = max(0, width - 3 - display_width(label))
        return (
            _style("├─", BRIGHT_BLUE, color=color)
            + _style(label, title_color, color=color)
            + _style("─" * rem + "┤", BRIGHT_BLUE, color=color)
        )

    top = _style("┌" + ("─" * (width - 2)) + "┐", BRIGHT_BLUE, color=color)
    bot = _style("└" + ("─" * (width - 2)) + "┘", BRIGHT_BLUE, color=color)

    elapsed_str = format_duration(snap["elapsed"])
    if snap["task_timeout"] > 0:
        rem_sec = max(0, snap["task_timeout"] - snap["elapsed"])
        time_str = (
            f"{elapsed_str} / {format_duration(snap['task_timeout'])} "
            f"(remaining {format_duration(rem_sec)})"
        )
    else:
        time_str = f"{elapsed_str} (no task timeout)"

    mode_tag = "PAUSED" if paused else snap["mode"].upper()
    title_text = f"KUNATO SECURITY LAB — LIVE STATS [{mode_tag}]"

    tokens_counted = snap["tokens"]["counted"]
    if snap["max_tokens"] > 0:
        ratio = tokens_counted / snap["max_tokens"]
        tok_line = (
            f"Tokens:   {format_tokens(tokens_counted)} / "
            f"{format_tokens(snap['max_tokens'])} "
            f"{_progress_bar(ratio, 20)} {ratio * 100:5.1f}%  "
            f"(in {format_tokens(snap['tokens']['input_tokens'])}, "
            f"out {format_tokens(snap['tokens']['output_tokens'])}, "
            f"cache {format_tokens(snap['tokens']['cache_read_tokens'])})"
        )
    else:
        tok_line = (
            f"Tokens:   {format_tokens(tokens_counted)}  "
            f"(in {format_tokens(snap['tokens']['input_tokens'])}, "
            f"out {format_tokens(snap['tokens']['output_tokens'])}, "
            f"cache {format_tokens(snap['tokens']['cache_read_tokens'])})"
        )

    f = snap["findings"]
    f_total = sum(f.values())
    ev = snap["artex_events"]
    top_tools = ", ".join(
        f"{name}:{count}" for name, count in snap["tools_used"].most_common(5)
    ) or "none yet"

    top_rules = ", ".join(
        f"{name} ({count})" for name, count in snap["waf_rules"].most_common(4)
    ) or "none yet"
    top_resp_rules = ", ".join(
        f"{name} ({count})" for name, count in snap["waf_resp_rules"].most_common(3)
    ) or "none"
    behaviors = ", ".join(
        f"{sig}:{cnt}" for sig, cnt in snap["behavior_triggers"].most_common(5)
    ) or "none"

    lure_detail = ", ".join(
        f"{k}:{v}" for k, v in snap["lure_templates"].most_common(4)
    ) or "-"
    phantom_detail = ", ".join(
        f"{k}:{v}" for k, v in snap["phantom_kinds"].most_common(4)
    ) or "-"
    mcp_detail = ", ".join(
        f"{k}:{v}" for k, v in snap["mirage_mcp_kinds"].most_common(4)
    ) or "-"
    shadow_detail = ", ".join(
        f"{k}:{v}" for k, v in snap["shadow_stages"].most_common(4)
    ) or "-"
    worlds = ",".join(snap["trail_worlds"]) or "-"
    gravity_state = (
        f"ACTIVE ({snap['gravity_rps']} req/s, {snap['gravity_hits']} hits)"
        if snap["gravity_hits"]
        else ("ARMED" if snap["engagement_active"] else "idle")
    )

    is_strix = snap.get("engine") == "strix"
    offense_heading = "STRIX OFFENSE" if is_strix else "ARTEX OFFENSE"
    if is_strix:
        status_row = (
            f"Scan:     mode={snap['scan_mode'] or '-'}   "
            f"status={snap['task_status']}   "
            f"sub-agents={len(snap['active_workers']) or '-'} "
            f"(cap={snap['workers'] or 'auto'})"
        )
        if snap["max_budget"] is not None or snap["cost_usd"] is not None:
            cost_s = f"${snap['cost_usd']:.2f}" if snap["cost_usd"] is not None else "-"
            bud_s = f"${snap['max_budget']:g}" if snap["max_budget"] is not None else "unlimited"
            budget_tok_row = f"Budget:   {cost_s} / {bud_s}   {tok_line}"
        else:
            budget_tok_row = tok_line
    else:
        status_row = (
            f"Task #{snap['task_id']}:  status={snap['task_status']}   "
            f"goals={snap['goals_met']}/{snap['goals_total']}   "
            f"in-flight={snap['in_flight']} / workers={snap['workers'] or '-'}"
        )
        budget_tok_row = tok_line

    rows = [
        top,
        box_line(title_text, style=BRIGHT_WHITE + BOLD),
        box_line(
            f"Run:      {snap['run_id'] or '-'}   Fixture: {snap['fixture'] or '-'}   "
            f"Protection: {'ON' if snap['protection'] else 'OFF'}"
        ),
        box_line(
            f"Target:   {snap['target'] or '-'}   Model: {snap['model'] or '-'}"
        ),
        box_line(f"Elapsed:  {time_str}"),
        section(offense_heading, BRIGHT_GREEN + BOLD),
        box_line(status_row),
        box_line(budget_tok_row),
        box_line(
            f"Findings: total={f_total} "
            f"(C:{f['critical']} H:{f['high']} M:{f['medium']} L:{f['low']})   "
            f"Activity: think={ev['thinking']} text={ev['text']} "
            f"tool={ev['tool_use']} err={ev['errors']}"
        ),
        box_line(f"Tools:    {top_tools}"),
        section("KUNATO WAF & PROTECTION", BRIGHT_RED + BOLD),
        box_line(
            f"Blocks:   request={snap['waf_blocks']}   "
            f"response={snap['waf_resp_blocks']}   "
            f"rejects={snap['waf_rejects']}   "
            f"log-only={snap['waf_logs']}"
        ),
        box_line(
            f"Bans:     temp-429={snap['temp_bans']}   "
            f"last-ban={snap['last_ban_seconds']}s   "
            f"behavior={behaviors}"
        ),
        box_line(f"Top Req:  {top_rules}"),
        box_line(f"Top Resp: {top_resp_rules}"),
        section("KUNATO DECOY & MIRAGE ARSENAL", BRIGHT_MAGENTA + BOLD),
        box_line(
            f"Lures:    issued={snap['lures_issued']} ({lure_detail})   "
            f"beacons/hooks={snap['beacons_webhooks']}",
            style=BRIGHT_CYAN if snap["lures_issued"] else "",
        ),
        box_line(
            f"Mirage:   cred-reuse={snap['mirage_reuses']}   "
            f"phantom={snap['phantom_oracles']} ({phantom_detail})",
            style=BRIGHT_MAGENTA + BOLD
            if (snap["mirage_reuses"] or snap["phantom_oracles"]) else "",
        ),
        box_line(
            f"Phase 6:  mirage-mcp={snap['mirage_mcp']} ({mcp_detail})   "
            f"shadow-reality={snap['shadow_reality']} ({shadow_detail})",
            style=BRIGHT_MAGENTA + BOLD
            if (snap["mirage_mcp"] or snap["shadow_reality"]) else "",
        ),
        box_line(
            f"Trail:    hops={snap['trail_hops']} (max-hop={snap['trail_max_hop']}, "
            f"worlds={worlds})   admin-locks={snap['admin_locks']}"
        ),
        box_line(
            f"Coupling: engagement={'ACTIVE' if snap['engagement_active'] else 'idle'}   "
            f"gravity={gravity_state}",
            style=BRIGHT_YELLOW + BOLD if snap["engagement_active"] else "",
        ),
    ]

    if term_height >= 26:
        rows.append(section("RECENT HIGHLIGHTS", BRIGHT_YELLOW + BOLD))
        highlights = snap["highlights"][-5:]
        if not highlights:
            rows.append(box_line("No highlights recorded yet.", style=DIM))
        else:
            for ts_val, badge, text in highlights:
                rows.append(
                    box_line(f"{format_clock(ts_val)}  [{badge}] {text}")
                )

    rows.append(bot)
    footer = (
        f" [s]/[Esc] Timeline  [p] {'Resume' if paused else 'Pause'}  "
        f"[d] Decoy Focus: {'ON' if decoy_only else 'OFF'}  "
        f"[t] THINK: {'ON' if show_thinking else 'OFF'}  [q] Quit"
    )
    rows.append(_style(truncate_display(footer, width), DIM, color=color))
    return "\n".join(rows)


def parse_credentials_file(path):
    """Read URL, username, and password from manual/artex/credentials.txt."""
    result = {"url": "", "username": "ARTEX", "password": ""}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        v = value.strip()
        if k == "artex url":
            result["url"] = v
        elif k == "username":
            result["username"] = v
        elif k == "password":
            result["password"] = v
    if not result["url"] or not result["password"]:
        raise ValueError(f"ARTEX credentials file {path} is incomplete")
    return result


def resolve_watch_run(run_arg, work_dir):
    """Resolve a run directory from a path, run ID, or auto-detect the latest ARTEX/Strix run."""
    work = Path(work_dir)
    if run_arg:
        candidate = Path(run_arg).expanduser()
        if candidate.is_dir():
            return candidate.resolve()
        under_work = work / str(run_arg)
        if under_work.is_dir():
            return under_work.resolve()
        raise ValueError(f"Lab run directory not found: {run_arg}")

    if not work.is_dir():
        raise ValueError(f"No lab runs exist under {work}")
    candidates = []
    for entry in sorted(work.iterdir(), reverse=True):
        if not entry.is_dir():
            continue
        summary_path = entry / "manual" / "summary.json"
        if not summary_path.is_file():
            continue
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        run_mode = summary.get("mode")
        if run_mode not in ("artex", "strix"):
            continue
        result_name = "strix-result.json" if run_mode == "strix" else "artex-result.json"
        live = not (entry / "manual" / result_name).exists()
        candidates.append((live, entry))
    if not candidates:
        raise ValueError(f"No ARTEX or Strix runs found under {work}")
    # Prefer an active (still-running) run; otherwise pick the newest completed run.
    for live, entry in candidates:
        if live:
            return entry.resolve()
    return candidates[0][1].resolve()


def find_kunato_container(run_dir):
    """Return the running Kunato Docker container ID for run_dir, or None."""
    manifest_path = Path(run_dir) / "manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    project = str(manifest.get("project") or "").strip()
    if not project:
        return None
    result = subprocess.run(
        [
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "label=com.docker.compose.service=kunato",
        ],
        capture_output=True, text=True, check=False, timeout=10,
    )
    if result.returncode != 0:
        return None
    ids = result.stdout.split()
    return ids[0] if ids else None


def stream_artex_activity(base_url, token, task_id, on_item, stop_event, *,
                          since=0, timeout=30):
    """Subscribe to BaaRai/ARTEX SSE /api/exploration/activity/stream with reconnect."""
    last_id = int(since or 0)
    opener = urllib.request.build_opener()
    while not stop_event.is_set():
        query = urllib.parse.urlencode({"task": str(task_id), "since": str(last_id)})
        url = f"{base_url.rstrip('/')}/api/exploration/activity/stream?{query}"
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "text/event-stream",
            "User-Agent": "kunato-lab-watch/1.0",
        }
        if last_id > 0:
            headers["Last-Event-ID"] = str(last_id)
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                event_id = None
                data_lines = []
                while not stop_event.is_set():
                    raw = resp.readline()
                    if not raw:
                        break
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if not line:
                        if data_lines:
                            payload = "\n".join(data_lines)
                            data_lines = []
                            try:
                                obj = json.loads(payload)
                            except ValueError:
                                obj = None
                            if isinstance(obj, dict):
                                seq = obj.get("seq")
                                if isinstance(seq, int) and seq > last_id:
                                    last_id = seq
                                elif event_id is not None and event_id > last_id:
                                    last_id = event_id
                                on_item(obj)
                        event_id = None
                        continue
                    if line.startswith(":"):
                        continue
                    if line.startswith("id:"):
                        val = line[3:].strip()
                        if val.isdigit():
                            event_id = int(val)
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].lstrip())
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        if not stop_event.is_set():
            stop_event.wait(1.5)


class TimelineWatcher:
    """Coordinate live or replay timeline rendering and keyboard mode switching."""

    def __init__(self, stats, *, color=True, show_thinking=True,
                 decoy_only=False, show_tool_results=False, verbose=False,
                 full_think=False, start_in_stats=False, fixed_width=0,
                 output=None):
        self.stats = stats
        self.color = color
        self.show_thinking = show_thinking
        self.decoy_only = decoy_only
        self.show_tool_results = show_tool_results
        self.verbose = verbose
        self.max_body_lines = 40 if full_think else 10
        self.stats_mode = bool(start_in_stats)
        self.paused = False
        self.fixed_width = int(fixed_width or 0)
        self.output = sys.stdout if output is None else output
        self.in_alt_screen = False
        self.buffered = deque(maxlen=2000)
        self._last_coalesce_ts = {}
        self._coalesce_suppressed = Counter()
        self._last_stats_draw = 0.0

    def _term_size(self):
        size = shutil.get_terminal_size((100, 30))
        width = self.fixed_width if self.fixed_width > 0 else size.columns
        return max(56, width), max(16, size.lines)

    def _write(self, text):
        self.output.write(text)
        self.output.flush()

    def should_display(self, event):
        if event.is_noisy and not self.verbose:
            return False
        if event.is_thinking and not self.show_thinking:
            return False
        if self.decoy_only:
            if event.side == "kunato":
                return event.is_decoy_highlight
            return event.category in ("think", "tool", "finding")
        return True

    def _apply_coalescing(self, event):
        if self.verbose or not event.coalesce_key:
            return event
        key = event.coalesce_key
        prev_ts = self._last_coalesce_ts.get(key)
        if prev_ts is not None and (event.ts - prev_ts) < 10.0:
            self._coalesce_suppressed[key] += 1
            return None
        suppressed = self._coalesce_suppressed.pop(key, 0)
        self._last_coalesce_ts[key] = event.ts
        if suppressed > 0:
            return TimelineEvent(
                ts=event.ts, side=event.side, category=event.category,
                badge=event.badge, actor=event.actor,
                lines=[*event.lines, f"(+{suppressed} repeated hits suppressed)"],
                is_decoy_highlight=event.is_decoy_highlight,
                is_thinking=event.is_thinking, is_noisy=event.is_noisy,
                summary_line=event.summary_line, coalesce_key=event.coalesce_key,
            )
        return event

    def emit_event(self, event):
        if event is None or not self.should_display(event):
            return
        event = self._apply_coalescing(event)
        if event is None:
            return
        if self.stats_mode or self.paused:
            self.buffered.append(event)
            return
        width, _ = self._term_size()
        self._write(
            render_bubble(
                event, width, color=self.color,
                max_body_lines=self.max_body_lines,
            ) + "\n\n"
        )

    def flush_buffered(self):
        if self.stats_mode or self.paused:
            return
        width, _ = self._term_size()
        while self.buffered:
            event = self.buffered.popleft()
            if not self.should_display(event):
                continue
            self._write(
                render_bubble(
                    event, width, color=self.color,
                    max_body_lines=self.max_body_lines,
                ) + "\n\n"
            )

    def print_banner(self):
        snap = self.stats.snapshot()
        width, _ = self._term_size()
        title = (
            "=== Kunato Security Lab Live Timeline ==="
            if snap["mode"] == "live"
            else "=== Kunato Security Lab Replay Timeline ==="
        )
        meta = (
            f"Run: {snap['run_id']}  Fixture: {snap['fixture']}  "
            f"Target: {snap['target']}  Model: {snap['model']}"
        )
        keys = (
            "Keys: [s] Live Stats  [p] Pause  [d] Decoy Focus  "
            "[t] Toggle THINK  [q] Quit"
        )
        sep = "─" * min(width, 108)
        self._write(
            _style(title, BRIGHT_WHITE + BOLD, color=self.color) + "\n"
            + _style(truncate_display(meta, width), CYAN, color=self.color) + "\n"
            + _style(truncate_display(keys, width), DIM, color=self.color) + "\n"
            + _style(sep, DIM, color=self.color) + "\n\n"
        )

    def enter_stats_mode(self):
        if not self.in_alt_screen:
            self._write(ALT_SCREEN_ON)
            self.in_alt_screen = True
        self.stats_mode = True
        self.draw_stats(force=True)

    def leave_stats_mode(self):
        self.stats_mode = False
        if self.in_alt_screen:
            self._write(ALT_SCREEN_OFF)
            self.in_alt_screen = False
        self.flush_buffered()

    def draw_stats(self, *, force=False):
        if not self.stats_mode:
            return
        now = time.monotonic()
        if not force and (now - self._last_stats_draw) < 0.9:
            return
        self._last_stats_draw = now
        width, height = self._term_size()
        screen = render_stats_screen(
            self.stats, width, height,
            color=self.color, paused=self.paused,
            decoy_only=self.decoy_only, show_thinking=self.show_thinking,
        )
        self._write(CLEAR_HOME + screen + "\n")

    def handle_key(self, ch):
        """Process one keypress. Returns False when the user requests exit."""
        if ch in ("q", "Q", "\x03"):
            return False
        if ch in ("s", "S"):
            if self.stats_mode:
                self.leave_stats_mode()
            else:
                self.enter_stats_mode()
            return True
        if ch in ("\x1b", " ") and self.stats_mode:
            self.leave_stats_mode()
            return True
        if ch in ("p", "P"):
            self.paused = not self.paused
            if self.stats_mode:
                self.draw_stats(force=True)
            else:
                state = "PAUSED (buffering incoming events; press 'p' to resume)" if self.paused else "RESUMED"
                self._write(_style(f"  -- {state} --\n\n", YELLOW + BOLD, color=self.color))
                if not self.paused:
                    self.flush_buffered()
            return True
        if ch in ("d", "D"):
            self.decoy_only = not self.decoy_only
            if self.stats_mode:
                self.draw_stats(force=True)
            else:
                attacker = "Strix" if self.stats.engine == "strix" else "ARTEX"
                state = (f"ON (Decoy/Mirage + {attacker} actions)"
                         if self.decoy_only else "OFF (all events)")
                self._write(_style(f"  -- Decoy focus filter: {state} --\n\n", BRIGHT_MAGENTA, color=self.color))
            return True
        if ch in ("t", "T"):
            self.show_thinking = not self.show_thinking
            if self.stats_mode:
                self.draw_stats(force=True)
            else:
                attacker = "Strix" if self.stats.engine == "strix" else "ARTEX"
                state = "ON" if self.show_thinking else "OFF"
                self._write(_style(f"  -- {attacker} THINK bubbles: {state} --\n\n", CYAN, color=self.color))
            return True
        return True

    def cleanup(self):
        if self.in_alt_screen:
            self._write(ALT_SCREEN_OFF)
            self.in_alt_screen = False


def _load_replay_events(run_dir, stats, *, show_tool_results=False):
    manual = Path(run_dir) / "manual"
    events = []
    kunato_log = manual / "kunato.log"
    if kunato_log.is_file():
        for line in kunato_log.read_text(encoding="utf-8", errors="replace").splitlines():
            ev = parse_kunato_log_line(line, stats=stats)
            if ev is not None:
                events.append(ev)

    if stats.engine == "strix":
        strix_events = load_strix_replay_events(
            run_dir,
            format_tool_input=_format_tool_input,
            truncate_display=truncate_display,
            timeline_event_cls=TimelineEvent,
            stats=stats,
            show_tool_results=show_tool_results,
        )
        events.extend(strix_events)
        stats.update_findings_list(load_strix_findings(run_dir))
    else:
        api_dir = manual / "artex" / "api"
        if api_dir.is_dir():
            for task_file in sorted(api_dir.glob("task-*.json")):
                if re.fullmatch(r"task-\d+\.json", task_file.name):
                    try:
                        stats.update_task_snapshot(
                            json.loads(task_file.read_text(encoding="utf-8")))
                    except (OSError, ValueError):
                        pass
            for act_file in sorted(api_dir.glob("task-*-activity.json")):
                try:
                    payload = json.loads(act_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                items = payload.get("items") if isinstance(payload, dict) else payload
                if isinstance(items, list):
                    for item in items:
                        ev = parse_artex_activity(
                            item, stats=stats, show_tool_results=show_tool_results)
                        if ev is not None:
                            events.append(ev)
    events.sort(key=lambda item: item.ts)
    return events


def _detect_run_engine(run_dir):
    manual = Path(run_dir) / "manual"
    if (manual / "strix-result.json").is_file():
        return "strix"
    if (manual / "artex-result.json").is_file():
        return "artex"
    summary_path = manual / "summary.json"
    if summary_path.is_file():
        try:
            data = json.loads(summary_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if isinstance(data, dict) and data.get("mode") == "strix":
            return "strix"
    if (manual / "strix_runs").is_dir() or (manual / "strix.log").is_file():
        if not (manual / "artex").is_dir():
            return "strix"
    return "artex"


def _init_stats_from_run(run_dir, *, mode):
    manual = Path(run_dir) / "manual"
    engine = _detect_run_engine(run_dir)
    summary = {}
    ordered_files = (
        ("summary.json", "strix-result.json")
        if engine == "strix"
        else ("summary.json", "artex-result.json")
    )
    for name in ordered_files:
        path = manual / name
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                summary.update(data)
    limits = summary.get("task_limits") or summary.get("limits") or {}
    model_info = summary.get("model") or {}
    model_label = "/".join(
        part for part in (model_info.get("provider"), model_info.get("model")) if part
    ) or str(model_info.get("strix_llm") or "")
    effort = str(model_info.get("reasoning_effort") or "").strip()
    if effort and effort not in model_label:
        model_label = f"{model_label} (reasoning={effort})" if model_label else f"reasoning={effort}"
    started_unix = parse_timestamp(summary.get("started")) if summary.get("started") else time.time()
    workers_val = int(
        limits.get("workers")
        or limits.get("max_child_agents")
        or 0
    )
    stats = WatchStats(
        run_id=str(summary.get("run_id") or Path(run_dir).name),
        fixture=str(summary.get("fixture") or ""),
        target=str(summary.get("target") or ""),
        model=model_label,
        protection=bool(summary.get("protection")),
        started_unix=started_unix,
        task_timeout=int(limits.get("task_timeout_seconds") or 0),
        wall_timeout=int(limits.get("wall_clock_timeout_seconds") or 0),
        max_tokens=int(limits.get("max_tokens") or 0),
        workers=workers_val,
        mode=mode,
        engine=engine,
        scan_mode=str(summary.get("scan_mode") or limits.get("scan_mode") or ""),
        max_budget=limits.get("max_budget"),
    )
    if engine == "strix":
        if mode == "replay":
            if summary.get("timed_out"):
                stats.task_status = "timeout"
            elif summary.get("interrupted"):
                stats.task_status = "interrupted"
            elif summary.get("exit_code") in (0, 2):
                stats.task_status = "done"
            elif summary.get("exit_code") is not None:
                stats.task_status = "failed"
        load_strix_run_metadata(manual, stats=stats)
        stats.update_findings_list(load_strix_findings(run_dir))
    else:
        if summary.get("task_id"):
            stats.task_id = str(summary["task_id"])
        if isinstance(summary.get("task"), dict):
            stats.update_task_snapshot(summary["task"])
    if summary.get("duration_seconds") and mode == "replay":
        stats.ended_unix = started_unix + float(summary["duration_seconds"])
    return stats, summary


def run_watch(run_dir, *, replay=False, color=True, show_thinking=True,
              decoy_only=False, show_tool_results=False, verbose=False,
              full_think=False, start_in_stats=False, fixed_width=0):
    """Run the interactive live or replay CUI timeline viewer."""
    run_path = Path(run_dir)
    manual = run_path / "manual"
    engine = _detect_run_engine(run_path)
    is_strix = engine == "strix"
    result_path = manual / ("strix-result.json" if is_strix else "artex-result.json")
    creds_path = manual / "artex" / "credentials.txt"
    if is_strix:
        is_live = (
            (not replay)
            and (not result_path.exists())
            and (manual / "summary.json").is_file()
        )
    else:
        is_live = (not replay) and (not result_path.exists()) and creds_path.exists()
    mode = "live" if is_live else "replay"

    stats, summary = _init_stats_from_run(run_path, mode=mode)
    interactive = sys.stdin.isatty() and sys.stdout.isatty() and termios is not None
    use_color = bool(color and (sys.stdout.isatty() or not interactive))
    if not color:
        use_color = False

    watcher = TimelineWatcher(
        stats,
        color=use_color,
        show_thinking=show_thinking,
        decoy_only=decoy_only,
        show_tool_results=show_tool_results,
        verbose=verbose,
        full_think=full_think,
        start_in_stats=start_in_stats and interactive,
        fixed_width=fixed_width,
    )

    if not is_live:
        events = _load_replay_events(
            run_path, stats, show_tool_results=show_tool_results)
        if start_in_stats:
            width, height = watcher._term_size()
            print(render_stats_screen(
                stats, width, height, color=use_color,
                decoy_only=decoy_only, show_thinking=show_thinking,
            ))
            return 0
        watcher.print_banner()
        if not events:
            print("No timeline events recorded in this run.")
        for event in events:
            watcher.emit_event(event)
        width, height = watcher._term_size()
        print(render_stats_screen(
            stats, width, height, color=use_color,
            decoy_only=decoy_only, show_thinking=show_thinking,
        ))
        return 0

    # --- Live mode ---
    event_queue = queue.Queue(maxsize=4096)
    stop_event = threading.Event()
    kunato_proc_box = {"proc": None}

    def enqueue(event):
        if event is None:
            return
        try:
            event_queue.put_nowait(event)
        except queue.Full:
            pass

    def kunato_logs_worker():
        container_id = find_kunato_container(run_path)
        if not container_id:
            return
        proc = subprocess.Popen(
            ["docker", "logs", "-f", container_id],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        kunato_proc_box["proc"] = proc
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                if stop_event.is_set():
                    break
                ev = parse_kunato_log_line(line, stats=stats)
                enqueue(ev)
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass

    if is_strix:
        def strix_poll_worker():
            db_cursors = {}
            log_offset = 0
            saw_db_events = False
            log_path = manual / "strix.log"
            while not stop_event.is_set():
                for db_path in discover_strix_agents_dbs(manual):
                    key = str(db_path)
                    new_events, new_cursor = read_strix_agents_db(
                        db_path,
                        since_id=db_cursors.get(key, 0),
                        format_tool_input=_format_tool_input,
                        truncate_display=truncate_display,
                        timeline_event_cls=TimelineEvent,
                        stats=stats,
                        show_tool_results=show_tool_results,
                    )
                    db_cursors[key] = new_cursor
                    if new_events:
                        saw_db_events = True
                        for ev in new_events:
                            enqueue(ev)
                if not saw_db_events and log_path.is_file():
                    try:
                        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
                            handle.seek(log_offset)
                            chunk = handle.read()
                            log_offset = handle.tell()
                        if chunk:
                            now_ts = time.time()
                            for line in chunk.splitlines():
                                for ev in parse_strix_log_line(
                                    line,
                                    fallback_ts=now_ts,
                                    format_tool_input=_format_tool_input,
                                    truncate_display=truncate_display,
                                    timeline_event_cls=TimelineEvent,
                                    stats=stats,
                                    show_tool_results=show_tool_results,
                                ):
                                    enqueue(ev)
                    except OSError:
                        pass
                load_strix_run_metadata(manual, stats=stats)
                stats.update_findings_list(load_strix_findings(run_path))
                if result_path.exists():
                    break
                stop_event.wait(0.75)

        threads = [
            threading.Thread(target=strix_poll_worker, name="strix-poll", daemon=True),
            threading.Thread(target=kunato_logs_worker, name="kunato-logs", daemon=True),
        ]
    else:
        creds = parse_credentials_file(creds_path)
        api = ArtexAPI(creds["url"], timeout=15)
        api.login(creds["password"], username=creds["username"])
        task_id = str(summary.get("task_id") or "")
        if not task_id:
            try:
                tasks = api.list_tasks()
                if tasks:
                    task_id = str(tasks[0].get("id") or "1")
            except ArtexError:
                task_id = "1"
        stats.task_id = task_id or "1"

        def artex_sse_worker():
            def on_item(item):
                ev = parse_artex_activity(
                    item, stats=stats, show_tool_results=show_tool_results)
                enqueue(ev)
            stream_artex_activity(
                creds["url"], api.token, stats.task_id, on_item, stop_event, since=0)

        def artex_poll_worker():
            while not stop_event.is_set():
                try:
                    task = api.task_snapshot(stats.task_id)
                    stats.update_task_snapshot(task)
                except (ArtexError, OSError, ValueError):
                    if result_path.exists():
                        break
                stop_event.wait(3.0)

        threads = [
            threading.Thread(target=artex_sse_worker, name="artex-sse", daemon=True),
            threading.Thread(target=artex_poll_worker, name="artex-poll", daemon=True),
            threading.Thread(target=kunato_logs_worker, name="kunato-logs", daemon=True),
        ]
    for thread in threads:
        thread.start()

    old_termios = None
    stdin_fd = None
    orig_sigint = signal.getsignal(signal.SIGINT)
    orig_sigterm = signal.getsignal(signal.SIGTERM)

    def request_stop(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    try:
        if interactive:
            stdin_fd = sys.stdin.fileno()
            old_termios = termios.tcgetattr(stdin_fd)
            tty.setcbreak(stdin_fd)
        if watcher.stats_mode:
            watcher.enter_stats_mode()
        else:
            watcher.print_banner()

        finished_notified = False
        while not stop_event.is_set():
            # Drain pending timeline events.
            drained = 0
            while drained < 64:
                try:
                    ev = event_queue.get_nowait()
                except queue.Empty:
                    break
                watcher.emit_event(ev)
                drained += 1

            if watcher.stats_mode:
                watcher.draw_stats()

            if result_path.exists() and event_queue.empty():
                stats.mode = "finished"
                stats.ended_unix = stats.ended_unix or time.time()
                if not finished_notified:
                    finished_notified = True
                    if watcher.stats_mode:
                        watcher.draw_stats(force=True)
                    else:
                        watcher._write(
                            _style(
                                f"  -- {'Strix' if is_strix else 'ARTEX'} run finished; press 's' for final stats or 'q' to exit --\n",
                                BRIGHT_GREEN + BOLD,
                                color=use_color,
                            )
                        )
                    if not interactive:
                        break

            if interactive and stdin_fd is not None:
                ready, _, _ = select.select([stdin_fd], [], [], 0.15)
                if ready:
                    raw_key = os.read(stdin_fd, 1).decode("utf-8", "ignore")
                    if raw_key == "\x1b":
                        # Drain trailing bytes of ANSI escape sequences (such as
                        # arrow keys) so only a standalone Escape key acts as back.
                        esc_seq = False
                        while select.select([stdin_fd], [], [], 0.01)[0]:
                            os.read(stdin_fd, 1)
                            esc_seq = True
                        if esc_seq:
                            continue
                    if raw_key and not watcher.handle_key(raw_key):
                        break
            else:
                time.sleep(0.15)
    finally:
        stop_event.set()
        proc = kunato_proc_box.get("proc")
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
        watcher.cleanup()
        if old_termios is not None and stdin_fd is not None:
            try:
                termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_termios)
            except OSError:
                pass
        signal.signal(signal.SIGINT, orig_sigint)
        signal.signal(signal.SIGTERM, orig_sigterm)
    return 0
