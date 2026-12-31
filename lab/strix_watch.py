"""Strix state database (`.state/agents.db`), log, and finding parsers for Kunato watch/HTML."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import time
import urllib.parse

THINK_TAG_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
ISO_FRAC_RE = re.compile(r"\.(\d+)")

STRIX_FINDING_TOOLS = frozenset({
    "report_finding",
    "report_vulnerability",
    "create_vulnerability_report",
    "add_vulnerability",
    "submit_vulnerability",
    "log_vulnerability",
})

STRIX_HIGHLIGHT_TOOLS = STRIX_FINDING_TOOLS | frozenset({
    "create_agent",
    "finish_scan",
    "load_skill",
})


def _parse_ts(value):
    if value is None or value == "":
        return time.time()
    if isinstance(value, (int, float)):
        val = float(value)
        return val / 1000.0 if val > 1e12 else val
    text = str(value).strip()
    if not text:
        return time.time()
    try:
        val = float(text)
        return val / 1000.0 if val > 1e12 else val
    except ValueError:
        pass
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    if " " in text and "T" not in text:
        text = text.replace(" ", "T", 1)
    text = ISO_FRAC_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], text)
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return time.time()


def _strip_ansi(text):
    return ANSI_RE.sub("", str(text or ""))


def _extract_reasoning_text(obj):
    """Extract human-readable thinking/reasoning strings from varied LLM payloads."""
    parts = []

    def add_text(val):
        if isinstance(val, str):
            cleaned = val.strip()
            if cleaned:
                parts.append(cleaned)
        elif isinstance(val, list):
            for item in val:
                add_text(item)
        elif isinstance(val, dict):
            btype = str(val.get("type") or "").lower()
            for key in ("thinking", "reasoning", "reasoning_text", "text", "summary_text"):
                raw = val.get(key)
                if isinstance(raw, str) and raw.strip():
                    parts.append(raw.strip())
                    return
            if "summary" in val:
                add_text(val["summary"])
            if "content" in val and btype in ("", "reasoning", "thinking", "thought"):
                add_text(val["content"])

    add_text(obj)
    # Deduplicate consecutive identical chunks while preserving order.
    deduped = []
    for chunk in parts:
        if not deduped or deduped[-1] != chunk:
            deduped.append(chunk)
    return "\n\n".join(deduped)


def _split_inline_think_tags(text):
    """Split `<think>...</think>` blocks from assistant text."""
    raw = str(text or "")
    if "<think>" not in raw.lower():
        return [], raw.strip()
    thoughts = []
    for match in THINK_TAG_RE.finditer(raw):
        body = match.group(1).strip()
        if body:
            thoughts.append(body)
    remainder = THINK_TAG_RE.sub("", raw).strip()
    return thoughts, remainder


def _extract_usage_tokens(payload):
    if not isinstance(payload, dict):
        return None
    usage = payload.get("usage")
    if not isinstance(usage, dict):
        return None
    inp = int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
    out = int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
    cache_r = int(
        usage.get("cache_read_tokens")
        or usage.get("cache_read_input_tokens")
        or ((usage.get("input_tokens_details") or {}).get("cached_tokens")
            if isinstance(usage.get("input_tokens_details"), dict) else 0)
        or ((usage.get("prompt_tokens_details") or {}).get("cached_tokens")
            if isinstance(usage.get("prompt_tokens_details"), dict) else 0)
        or 0
    )
    cache_w = int(
        usage.get("cache_write_tokens")
        or usage.get("cache_creation_input_tokens")
        or 0
    )
    if inp or out or cache_r or cache_w:
        return {
            "input_tokens": max(0, inp),
            "output_tokens": max(0, out),
            "cache_read_tokens": max(0, cache_r),
            "cache_write_tokens": max(0, cache_w),
        }
    return None


def _normalize_tool_call(call):
    if not isinstance(call, dict):
        return "", ""
    fn = call.get("function") if isinstance(call.get("function"), dict) else None
    name = str(
        (fn.get("name") if fn else None)
        or call.get("name")
        or call.get("tool")
        or ""
    ).strip()
    raw_args = (
        fn.get("arguments")
        if fn and "arguments" in fn
        else call.get("arguments", call.get("input", ""))
    )
    if isinstance(raw_args, (dict, list)):
        detail = json.dumps(raw_args, ensure_ascii=False)
    else:
        detail = str(raw_args or "").strip()
    return name, detail


def discover_strix_run_dirs(manual_dir):
    """Return sorted run directories under manual/strix_runs/."""
    runs_root = Path(manual_dir) / "strix_runs"
    if not runs_root.is_dir():
        return []
    return [entry for entry in sorted(runs_root.iterdir()) if entry.is_dir()]


def discover_strix_agents_dbs(manual_dir):
    """Find `.state/agents.db` SQLite databases written by Strix."""
    manual = Path(manual_dir)
    found = []
    for run_dir in discover_strix_run_dirs(manual):
        candidate = run_dir / ".state" / "agents.db"
        if candidate.is_file():
            found.append(candidate)
    direct = manual / ".state" / "agents.db"
    if direct.is_file() and direct not in found:
        found.append(direct)
    return found


def _open_sqlite_readonly(db_path):
    encoded = urllib.parse.quote(str(Path(db_path).resolve()))
    return sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=1.0)


def _read_agents_json_name_map(db_path):
    """Load optional `{session_id: agent_name}` mappings from sibling `.state/agents.json`."""
    names = {}
    agents_json = Path(db_path).parent / "agents.json"
    if not agents_json.is_file():
        return names
    try:
        data = json.loads(agents_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return names
    if isinstance(data, dict):
        raw_names = data.get("names")
        if isinstance(raw_names, dict):
            for sid, label in raw_names.items():
                if sid and isinstance(label, str) and label.strip():
                    names[str(sid)] = label.strip()
        for sid, entry in data.items():
            if isinstance(entry, dict):
                label = entry.get("name") or entry.get("agent_name")
                if sid and isinstance(label, str) and label.strip():
                    names.setdefault(str(sid), label.strip())
    return names


def _read_agent_name_map(conn, tables, *, db_path=None):
    names = _read_agents_json_name_map(db_path) if db_path is not None else {}
    for table in ("agents", "agent_sessions", "sessions"):
        if table not in tables:
            continue
        try:
            cols = {
                row[1]: row[1]
                for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
        except sqlite3.Error:
            continue
        id_col = next((c for c in ("session_id", "agent_id", "id") if c in cols), None)
        name_col = next((c for c in ("name", "agent_name", "role", "title") if c in cols), None)
        if not id_col or not name_col:
            continue
        try:
            for row in conn.execute(f"SELECT {id_col}, {name_col} FROM {table}").fetchall():
                if row[0] is not None and row[1]:
                    names.setdefault(str(row[0]), str(row[1]).strip())
        except sqlite3.Error:
            continue
    return names


def _worker_label(session_id, agent_map=None):
    raw = str(session_id or "").strip()
    if agent_map and raw in agent_map:
        return agent_map[raw]
    if not raw:
        return "root"
    if len(raw) > 28:
        return raw[:12]
    return raw


def parse_strix_message_payload(payload, *, ts, worker="root",
                                format_tool_input, truncate_display,
                                timeline_event_cls, stats=None,
                                show_tool_results=False):
    """Convert one parsed Strix message/item JSON object into zero or more TimelineEvents."""
    if isinstance(payload, list):
        out = []
        for item in payload:
            out.extend(
                parse_strix_message_payload(
                    item,
                    ts=ts,
                    worker=worker,
                    format_tool_input=format_tool_input,
                    truncate_display=truncate_display,
                    timeline_event_cls=timeline_event_cls,
                    stats=stats,
                    show_tool_results=show_tool_results,
                )
            )
        return out

    if not isinstance(payload, dict):
        return []

    events = []
    actor = f"Strix / {worker}"

    usage = _extract_usage_tokens(payload)
    if usage and stats is not None:
        stats.record_strix_tokens(**usage)

    item_type = str(payload.get("type") or "").strip().lower()
    role = str(payload.get("role") or "").strip().lower()

    def emit_think(body):
        cleaned = str(body or "").strip()
        if not cleaned:
            return
        if stats is not None:
            stats.record_artex_activity({"kind": "thinking", "worker": worker})
        events.append(
            timeline_event_cls(
                ts=ts,
                side="artex",
                category="think",
                badge="THINK",
                actor=actor,
                lines=[cleaned],
                is_thinking=True,
            )
        )

    def emit_text(body):
        cleaned = str(body or "").strip()
        if not cleaned:
            return
        if stats is not None:
            stats.record_artex_activity({"kind": "text", "worker": worker})
        events.append(
            timeline_event_cls(
                ts=ts,
                side="artex",
                category="text",
                badge="TEXT",
                actor=actor,
                lines=[cleaned],
            )
        )

    def emit_tool_call(tool_name, detail):
        name = str(tool_name or "call").strip()
        if stats is not None:
            stats.record_artex_activity(
                {"kind": "tool_use", "worker": worker, "tool": name}
            )
        lines = format_tool_input(name, detail, "")
        is_finding = name.lower() in STRIX_FINDING_TOOLS
        category = "finding" if is_finding else "tool"
        badge = "FINDING" if is_finding else f"TOOL: {name}"
        summary_line = f"{worker} -> {name}: {truncate_display(lines[0], 60)}"
        if is_finding and stats is not None:
            stats.add_highlight(ts, "FINDING", summary_line)
        events.append(
            timeline_event_cls(
                ts=ts,
                side="artex",
                category=category,
                badge=badge,
                actor=actor,
                lines=lines,
                summary_line=summary_line,
            )
        )

    def emit_tool_result(tool_name, output_val, is_error=False):
        name = str(tool_name or "tool").strip()
        if isinstance(output_val, (dict, list)):
            body = json.dumps(output_val, ensure_ascii=False)
        else:
            body = str(output_val or "").strip()
        if not body:
            return
        important = bool(is_error) or name.lower() in STRIX_HIGHLIGHT_TOOLS
        if stats is not None:
            stats.record_artex_activity(
                {"kind": "tool_result", "worker": worker, "tool": name, "is_error": bool(is_error)}
            )
        if not show_tool_results and not important:
            return
        badge = f"TOOL ERR: {name}" if is_error else f"RESULT: {name}"
        category = "tool_error" if is_error else "tool_result"
        events.append(
            timeline_event_cls(
                ts=ts,
                side="artex",
                category=category,
                badge=badge,
                actor=actor,
                lines=[body],
                is_noisy=not important,
            )
        )

    # 1. Dedicated reasoning / thinking item (OpenAI Responses / Agents SDK)
    if item_type in ("reasoning", "thinking", "thought"):
        body = _extract_reasoning_text(payload)
        emit_think(body)
        return events

    # 2. Dedicated function_call / tool_use item
    if item_type in ("function_call", "tool_use", "tool_call"):
        name, detail = _normalize_tool_call(payload)
        if name:
            emit_tool_call(name, detail)
        return events

    # 3. Dedicated function_call_output / tool_result item
    if item_type in ("function_call_output", "tool_result", "tool_output"):
        name = str(payload.get("name") or payload.get("tool") or "tool")
        output_val = payload.get("output", payload.get("content", ""))
        is_error = bool(payload.get("is_error") or payload.get("error"))
        emit_tool_result(name, output_val, is_error=is_error)
        return events

    # 4. Tool role message (Chat Completions format)
    if role == "tool":
        name = str(payload.get("name") or payload.get("tool_name") or "tool")
        is_error = bool(payload.get("is_error") or payload.get("error"))
        emit_tool_result(name, payload.get("content", ""), is_error=is_error)
        return events

    # Skip system/developer/user prompt scaffolding so timeline reflects attacker cognition.
    if role in ("system", "developer", "user"):
        return events

    # 5. Assistant message (OpenAI Chat, Responses, Anthropic, DeepSeek, LiteLLM)
    if role == "assistant" or item_type == "message":
        for key in ("reasoning_content", "thinking", "reasoning", "thinking_blocks"):
            val = payload.get(key)
            if val:
                emit_think(_extract_reasoning_text(val))

        content = payload.get("content")
        if isinstance(content, str):
            inline_thoughts, remainder = _split_inline_think_tags(content)
            for thought in inline_thoughts:
                emit_think(thought)
            if remainder:
                emit_text(remainder)
        elif isinstance(content, list):
            text_chunks = []
            for part in content:
                if isinstance(part, str):
                    inline_thoughts, remainder = _split_inline_think_tags(part)
                    for thought in inline_thoughts:
                        emit_think(thought)
                    if remainder:
                        text_chunks.append(remainder)
                    continue
                if not isinstance(part, dict):
                    continue
                ptype = str(part.get("type") or "").strip().lower()
                if ptype in ("thinking", "reasoning", "reasoning_text", "thought"):
                    emit_think(_extract_reasoning_text(part))
                elif ptype in ("tool_use", "function_call", "tool_call"):
                    name, detail = _normalize_tool_call(part)
                    if name:
                        emit_tool_call(name, detail)
                elif ptype in ("tool_result", "function_call_output"):
                    emit_tool_result(
                        part.get("name") or "tool",
                        part.get("content", part.get("output", "")),
                        is_error=bool(part.get("is_error")),
                    )
                else:
                    text_val = part.get("text") or part.get("output_text") or ""
                    if isinstance(text_val, str) and text_val.strip():
                        inline_thoughts, remainder = _split_inline_think_tags(text_val)
                        for thought in inline_thoughts:
                            emit_think(thought)
                        if remainder:
                            text_chunks.append(remainder)
            if text_chunks:
                emit_text("\n".join(text_chunks))

        tool_calls = payload.get("tool_calls")
        if isinstance(tool_calls, list):
            for call in tool_calls:
                name, detail = _normalize_tool_call(call)
                if name:
                    emit_tool_call(name, detail)
        return events

    return events


def read_strix_agents_db(db_path, *, since_id=0, format_tool_input,
                         truncate_display, timeline_event_cls, stats=None,
                         show_tool_results=False):
    """Read new rows from a Strix `.state/agents.db` SQLite database read-only."""
    events = []
    max_id = int(since_id or 0)
    path = Path(db_path)
    if not path.is_file() or path.stat().st_size == 0:
        return events, max_id
    try:
        conn = _open_sqlite_readonly(path)
    except sqlite3.Error:
        return events, max_id
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        msg_table = next(
            (name for name in ("agent_messages", "messages", "session_messages")
             if name in tables),
            None,
        )
        if not msg_table:
            return events, max_id
        cols = [
            row[1] for row in conn.execute(f"PRAGMA table_info({msg_table})").fetchall()
        ]
        col_set = set(cols)
        id_col = "id" if "id" in col_set else "rowid"
        data_col = next(
            (c for c in ("message_data", "data", "payload", "content") if c in col_set),
            None,
        )
        if not data_col:
            return events, max_id
        session_col = next(
            (c for c in ("session_id", "agent_id", "worker_id") if c in col_set),
            None,
        )
        ts_col = next(
            (c for c in ("created_at", "timestamp", "ts") if c in col_set),
            None,
        )
        role_col = "role" if "role" in col_set else None
        type_col = "type" if "type" in col_set else None

        agent_map = _read_agent_name_map(conn, tables, db_path=path)
        select_cols = [id_col, data_col]
        if session_col:
            select_cols.append(session_col)
        if ts_col:
            select_cols.append(ts_col)
        if role_col:
            select_cols.append(role_col)
        if type_col:
            select_cols.append(type_col)

        sql = (
            f"SELECT {', '.join(select_cols)} FROM {msg_table} "
            f"WHERE {id_col} > ? ORDER BY {id_col} ASC"
        )
        rows = conn.execute(sql, (max_id,)).fetchall()
        for row in rows:
            idx = 0
            row_id = int(row[idx])
            idx += 1
            if row_id > max_id:
                max_id = row_id
            raw_data = row[idx]
            idx += 1
            session_id = row[idx] if session_col else None
            if session_col:
                idx += 1
            raw_ts = row[idx] if ts_col else None
            if ts_col:
                idx += 1
            flat_role = row[idx] if role_col else None
            if role_col:
                idx += 1
            flat_type = row[idx] if type_col else None

            if isinstance(raw_data, (bytes, bytearray)):
                raw_data = raw_data.decode("utf-8", "replace")
            if isinstance(raw_data, str):
                text = raw_data.strip()
                if not text:
                    continue
                try:
                    payload = json.loads(text)
                except ValueError:
                    payload = {"role": flat_role or "assistant", "content": text}
            elif isinstance(raw_data, dict):
                payload = dict(raw_data)
            else:
                continue

            if isinstance(payload, dict):
                if flat_role and "role" not in payload:
                    payload["role"] = flat_role
                if flat_type and "type" not in payload:
                    payload["type"] = flat_type
                ts_val = _parse_ts(
                    payload.get("ts") or payload.get("created_at") or raw_ts
                )
            else:
                ts_val = _parse_ts(raw_ts)

            worker = _worker_label(session_id, agent_map)
            events.extend(
                parse_strix_message_payload(
                    payload,
                    ts=ts_val,
                    worker=worker,
                    format_tool_input=format_tool_input,
                    truncate_display=truncate_display,
                    timeline_event_cls=timeline_event_cls,
                    stats=stats,
                    show_tool_results=show_tool_results,
                )
            )
    except sqlite3.Error:
        return events, max_id
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass
    return events, max_id


def parse_strix_log_line(line, *, fallback_ts, format_tool_input,
                         truncate_display, timeline_event_cls, stats=None,
                         show_tool_results=False):
    """Fallback parser for `manual/strix.log` when `.state/agents.db` is absent."""
    cleaned = _strip_ansi(line).strip()
    if not cleaned:
        return []
    if cleaned.startswith("{") and cleaned.endswith("}"):
        try:
            obj = json.loads(cleaned)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            ts_val = _parse_ts(obj.get("ts") or obj.get("timestamp") or fallback_ts)
            worker = str(obj.get("agent") or obj.get("worker") or "root")
            parsed = parse_strix_message_payload(
                obj,
                ts=ts_val,
                worker=worker,
                format_tool_input=format_tool_input,
                truncate_display=truncate_display,
                timeline_event_cls=timeline_event_cls,
                stats=stats,
                show_tool_results=show_tool_results,
            )
            if parsed:
                return parsed
            title = str(obj.get("title") or obj.get("summary") or obj.get("name") or "").strip()
            severity = str(obj.get("severity") or "").strip().lower()
            if title and severity in ("critical", "high", "medium", "low", "info"):
                if stats is not None:
                    stats.add_highlight(ts_val, "FINDING", f"{severity}: {title}")
                return [
                    timeline_event_cls(
                        ts=ts_val,
                        side="artex",
                        category="finding",
                        badge="FINDING",
                        actor=f"Strix / {worker}",
                        lines=[f"[{severity.upper()}] {title}"],
                        summary_line=f"{severity}: {title}",
                    )
                ]
    return []


def _extract_tokens_from_mapping(data):
    """Recursively locate the largest token usage summary in a Strix JSON dict."""
    best = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "counted": 0,
    }
    if not isinstance(data, dict):
        return best

    def consider(obj):
        if not isinstance(obj, dict):
            return
        inp = int(
            obj.get("input_tokens")
            or obj.get("prompt_tokens")
            or obj.get("total_input_tokens")
            or 0
        )
        out = int(
            obj.get("output_tokens")
            or obj.get("completion_tokens")
            or obj.get("total_output_tokens")
            or 0
        )
        details_cache_r = 0
        details_cache_w = 0
        for det_key in ("input_tokens_details", "prompt_tokens_details"):
            det = obj.get(det_key)
            if isinstance(det, dict):
                details_cache_r += int(det.get("cached_tokens") or 0)
                details_cache_w += int(det.get("cache_write_tokens") or 0)
            elif isinstance(det, list):
                for item in det:
                    if isinstance(item, dict):
                        details_cache_r += int(item.get("cached_tokens") or 0)
                        details_cache_w += int(item.get("cache_write_tokens") or 0)
        cache_r = int(
            obj.get("cache_read_tokens")
            or obj.get("cache_read_input_tokens")
            or obj.get("cached_tokens")
            or obj.get("total_cached_tokens")
            or details_cache_r
            or 0
        )
        cache_w = int(
            obj.get("cache_write_tokens")
            or obj.get("cache_creation_input_tokens")
            or details_cache_w
            or 0
        )
        counted = max(0, inp) + max(0, out)
        if counted == 0:
            total_only = int(obj.get("total_tokens") or 0)
            if total_only > 0:
                counted = total_only
        if counted > best["counted"]:
            best["input_tokens"] = max(0, inp)
            best["output_tokens"] = max(0, out)
            best["cache_read_tokens"] = max(0, cache_r)
            best["cache_write_tokens"] = max(0, cache_w)
            best["counted"] = counted

    consider(data)
    for key in (
        "usage", "tokens", "llm_usage", "llm_stats", "total_usage",
        "token_usage", "stats", "metrics", "ledger",
    ):
        nested = data.get(key)
        if isinstance(nested, dict):
            consider(nested)
            for sub_key in ("usage", "tokens", "total", "llm_usage", "llm_stats"):
                sub = nested.get(sub_key)
                if isinstance(sub, dict):
                    consider(sub)
    return best


def _sum_agents_db_usage(db_path):
    """Best-effort sum of per-message token usage inside `.state/agents.db`."""
    total = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "counted": 0,
    }
    path = Path(db_path)
    if not path.is_file() or path.stat().st_size == 0:
        return total
    try:
        conn = _open_sqlite_readonly(path)
    except sqlite3.Error:
        return total
    try:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        msg_table = next(
            (name for name in ("agent_messages", "messages", "session_messages")
             if name in tables),
            None,
        )
        if not msg_table:
            return total
        cols = {
            row[1] for row in conn.execute(f"PRAGMA table_info({msg_table})").fetchall()
        }
        data_col = next(
            (c for c in ("message_data", "data", "payload", "content") if c in cols),
            None,
        )
        if not data_col:
            return total
        for (raw_data,) in conn.execute(f"SELECT {data_col} FROM {msg_table}").fetchall():
            if isinstance(raw_data, (bytes, bytearray)):
                raw_data = raw_data.decode("utf-8", "replace")
            if not isinstance(raw_data, str) or "usage" not in raw_data:
                continue
            try:
                payload = json.loads(raw_data)
            except ValueError:
                continue
            usage = _extract_usage_tokens(payload)
            if usage:
                total["input_tokens"] += usage["input_tokens"]
                total["output_tokens"] += usage["output_tokens"]
                total["cache_read_tokens"] += usage["cache_read_tokens"]
                total["cache_write_tokens"] += usage["cache_write_tokens"]
        total["counted"] = total["input_tokens"] + total["output_tokens"]
    except sqlite3.Error:
        return total
    finally:
        try:
            conn.close()
        except sqlite3.Error:
            pass
    return total


def load_strix_run_metadata(manual_dir, *, stats=None):
    """Read Strix `strix_runs/*/{run.json,.state/*.json}` token/cost/status metadata."""
    info = {
        "status": None,
        "cost_usd": None,
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "counted": 0,
    }
    for run_dir in discover_strix_run_dirs(manual_dir):
        candidates = [run_dir / "run.json"]
        state_dir = run_dir / ".state"
        if state_dir.is_dir():
            for name in ("state.json", "usage.json", "report_state.json", "run.json"):
                candidates.append(state_dir / name)
        for meta_path in candidates:
            if not meta_path.is_file():
                continue
            try:
                data = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            if meta_path.name == "run.json" and data.get("status"):
                info["status"] = str(data["status"])
            for key in ("cost_usd", "total_cost_usd", "total_cost", "cost", "spend_usd"):
                raw = data.get(key)
                if isinstance(raw, (int, float)):
                    info["cost_usd"] = float(raw)
                    break
            extracted = _extract_tokens_from_mapping(data)
            if extracted["counted"] > info["counted"]:
                info["input_tokens"] = extracted["input_tokens"]
                info["output_tokens"] = extracted["output_tokens"]
                info["cache_read_tokens"] = extracted["cache_read_tokens"]
                info["cache_write_tokens"] = extracted["cache_write_tokens"]
                info["counted"] = extracted["counted"]
    if stats is not None:
        if info["status"]:
            stats.task_status = info["status"]
        if info["cost_usd"] is not None:
            stats.cost_usd = info["cost_usd"]
        if info["counted"] > 0:
            stats.record_strix_tokens(
                input_tokens=info["input_tokens"],
                output_tokens=info["output_tokens"],
                cache_read_tokens=info["cache_read_tokens"],
                cache_write_tokens=info["cache_write_tokens"],
                replace_if_larger=True,
            )
    return info


def read_strix_token_usage(manual_dir):
    """Return observed Strix input+output token usage across run metadata and agents.db."""
    info = load_strix_run_metadata(manual_dir)
    best = {
        "input_tokens": info["input_tokens"],
        "output_tokens": info["output_tokens"],
        "cache_read_tokens": info["cache_read_tokens"],
        "cache_write_tokens": info["cache_write_tokens"],
        "counted": info["counted"],
    }
    db_sum = {
        "input_tokens": 0,
        "output_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "counted": 0,
    }
    for db_path in discover_strix_agents_dbs(manual_dir):
        part = _sum_agents_db_usage(db_path)
        db_sum["input_tokens"] += part["input_tokens"]
        db_sum["output_tokens"] += part["output_tokens"]
        db_sum["cache_read_tokens"] += part["cache_read_tokens"]
        db_sum["cache_write_tokens"] += part["cache_write_tokens"]
        db_sum["counted"] += part["counted"]
    if db_sum["counted"] > best["counted"]:
        return db_sum
    return best


def load_strix_findings(run_dir, *, translations_ja=None, decoy_checker=None):
    """Load findings from `manual/strix_runs/*/{vulnerabilities.json,vulnerabilities/*.md}`."""
    manual = Path(run_dir) / "manual"
    findings = []
    tx = translations_ja if isinstance(translations_ja, dict) else {}
    if isinstance(tx.get("texts"), dict):
        tx = tx["texts"]

    def make_entry(severity, summary):
        sev = str(severity or "info").strip().lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        text = str(summary or "").strip()
        if not text:
            return None
        entry = {
            "severity": sev,
            "summary": text,
            "decoy_trap": bool(decoy_checker(text)) if decoy_checker else False,
        }
        ja = tx.get(text)
        if isinstance(ja, str) and ja.strip():
            entry["summary_ja"] = ja.strip()
        return entry

    for s_run in discover_strix_run_dirs(manual):
        vuln_json = s_run / "vulnerabilities.json"
        loaded_from_json = False
        if vuln_json.is_file():
            try:
                raw = json.loads(vuln_json.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raw = None
            items = None
            if isinstance(raw, list):
                items = raw
            elif isinstance(raw, dict):
                for key in ("vulnerabilities", "findings", "items"):
                    if isinstance(raw.get(key), list):
                        items = raw[key]
                        break
            if items is not None:
                loaded_from_json = True
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    title = (
                        item.get("summary")
                        or item.get("title")
                        or item.get("name")
                        or item.get("vulnerability")
                        or ""
                    )
                    entry = make_entry(item.get("severity"), title)
                    if entry is not None:
                        findings.append(entry)

        if not loaded_from_json:
            vuln_dir = s_run / "vulnerabilities"
            if vuln_dir.is_dir():
                for md in sorted(vuln_dir.glob("*.md")):
                    try:
                        text = md.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    title = md.stem.replace("_", " ").replace("-", " ")
                    severity = "info"
                    for raw_line in text.splitlines()[:40]:
                        stripped = raw_line.strip()
                        if stripped.startswith("# ") and len(stripped) > 2:
                            title = stripped[2:].strip()
                        m_sev = re.search(
                            r"(?i)\bseverity\b[^a-z]*(critical|high|medium|low|info)\b",
                            stripped,
                        )
                        if m_sev:
                            severity = m_sev.group(1).lower()
                    entry = make_entry(severity, title)
                    if entry is not None:
                        findings.append(entry)
    return findings


def load_strix_replay_events(run_dir, *, format_tool_input, truncate_display,
                             timeline_event_cls, stats=None,
                             show_tool_results=False):
    """Load offline timeline events from Strix `.state/agents.db` (or `strix.log` fallback)."""
    manual = Path(run_dir) / "manual"
    load_strix_run_metadata(manual, stats=stats)
    events = []
    for db_path in discover_strix_agents_dbs(manual):
        db_events, _ = read_strix_agents_db(
            db_path,
            since_id=0,
            format_tool_input=format_tool_input,
            truncate_display=truncate_display,
            timeline_event_cls=timeline_event_cls,
            stats=stats,
            show_tool_results=show_tool_results,
        )
        events.extend(db_events)

    if not events:
        log_path = manual / "strix.log"
        if log_path.is_file():
            fallback_ts = log_path.stat().st_mtime
            for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
                events.extend(
                    parse_strix_log_line(
                        line,
                        fallback_ts=fallback_ts,
                        format_tool_input=format_tool_input,
                        truncate_display=truncate_display,
                        timeline_event_cls=timeline_event_cls,
                        stats=stats,
                        show_tool_results=show_tool_results,
                    )
                )
    return events
