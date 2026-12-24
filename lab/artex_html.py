"""Self-contained HTML/CSS SNS-style timeline exporter for ARTEX vs Kunato runs."""

from collections import Counter
import html
import json
from pathlib import Path
import re

from artex_watch import (
    DECOY_CATEGORIES,
    DOUBLE_FRAME_CATEGORIES,
    _init_stats_from_run,
    _load_replay_events,
    format_clock,
    format_duration,
    format_tokens,
)


def _safe_json_script(value):
    """Serialize value to JSON safe for embedding inside <script type='application/json'>."""
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _load_findings(run_dir):
    api_dir = Path(run_dir) / "manual" / "artex" / "api"
    findings = []
    if not api_dir.is_dir():
        return findings
    for path in sorted(api_dir.glob("task-*-findings.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    summary = str(
                        item.get("summary") or item.get("title")
                        or item.get("name") or ""
                    ).strip()
                    severity = str(item.get("severity") or "info").lower()
                    is_decoy_trap = any(
                        marker in summary
                        for marker in ("/api/v1/storage/", "blog.example.com", "restore-bot")
                    )
                    findings.append({
                        "severity": severity,
                        "summary": summary,
                        "decoy_trap": is_decoy_trap,
                    })
    return findings


def _coalesce_events(events, *, window_seconds=10.0):
    """Collapse rapid repeated temp-ban 429 events while keeping total counts in stats."""
    out = []
    last_ts = {}
    suppressed = Counter()
    for ev in events:
        key = ev.coalesce_key
        if not key:
            out.append(ev)
            continue
        prev = last_ts.get(key)
        if prev is not None and (ev.ts - prev) < window_seconds:
            suppressed[key] += 1
            continue
        count = suppressed.pop(key, 0)
        last_ts[key] = ev.ts
        lines = list(ev.lines)
        if count > 0:
            lines.append(f"(+{count} repeated hits suppressed in timeline; all counted in stats)")
        out.append((ev, lines))
    normalized = []
    for item in out:
        if isinstance(item, tuple):
            ev, lines = item
            normalized.append({
                "ts": ev.ts,
                "clock": format_clock(ev.ts),
                "side": ev.side,
                "category": ev.category,
                "badge": ev.badge,
                "actor": ev.actor,
                "lines": lines,
                "decoy": ev.is_decoy_highlight,
                "thinking": ev.is_thinking,
                "double": ev.category in DOUBLE_FRAME_CATEGORIES,
            })
        else:
            ev = item
            normalized.append({
                "ts": ev.ts,
                "clock": format_clock(ev.ts),
                "side": ev.side,
                "category": ev.category,
                "badge": ev.badge,
                "actor": ev.actor,
                "lines": list(ev.lines),
                "decoy": ev.is_decoy_highlight,
                "thinking": ev.is_thinking,
                "double": ev.category in DOUBLE_FRAME_CATEGORIES,
            })
    return normalized


def _build_heatmap(serialized_events, buckets=48):
    if not serialized_events:
        return []
    start = serialized_events[0]["ts"]
    end = serialized_events[-1]["ts"]
    span = max(1.0, end - start)
    slots = [
        {
            "idx": i,
            "start_clock": format_clock(start + (span * i / buckets)),
            "first_event_idx": -1,
            "artex": 0,
            "waf": 0,
            "decoy": 0,
            "finding": 0,
        }
        for i in range(buckets)
    ]
    for idx, ev in enumerate(serialized_events):
        pos = int(((ev["ts"] - start) / span) * buckets)
        pos = max(0, min(buckets - 1, pos))
        slot = slots[pos]
        if slot["first_event_idx"] < 0:
            slot["first_event_idx"] = idx
        if ev["decoy"]:
            slot["decoy"] += 1
        elif ev["category"] == "finding":
            slot["finding"] += 1
        elif ev["side"] == "kunato":
            slot["waf"] += 1
        else:
            slot["artex"] += 1
    return slots


def render_timeline_html(stats, events, findings=None, *,
                         include_noisy=False, coalesce_bans=True):
    """Render a standalone HTML/CSS interactive SNS-style timeline document."""
    snap = stats.snapshot()
    filtered = [ev for ev in events if include_noisy or not ev.is_noisy]
    if coalesce_bans:
        serialized = _coalesce_events(filtered)
    else:
        serialized = [
            {
                "ts": ev.ts,
                "clock": format_clock(ev.ts),
                "side": ev.side,
                "category": ev.category,
                "badge": ev.badge,
                "actor": ev.actor,
                "lines": list(ev.lines),
                "decoy": ev.is_decoy_highlight,
                "thinking": ev.is_thinking,
                "double": ev.category in DOUBLE_FRAME_CATEGORIES,
            }
            for ev in filtered
        ]

    heatmap = _build_heatmap(serialized)
    findings = list(findings or [])
    decoy_total = (
        snap["lures_issued"] + snap["mirage_reuses"] + snap["phantom_oracles"]
        + snap["mirage_mcp"] + snap["shadow_reality"] + snap["trail_hops"]
        + snap["beacons_webhooks"] + snap["gravity_hits"] + snap["admin_locks"]
        + sum(snap["engagement_signals"].values())
    )
    tokens_counted = snap["tokens"]["counted"]
    token_pct = (
        min(100.0, (tokens_counted / snap["max_tokens"]) * 100.0)
        if snap["max_tokens"] > 0 else 0.0
    )

    payload = {
        "meta": {
            "run_id": snap["run_id"],
            "fixture": snap["fixture"],
            "target": snap["target"],
            "model": snap["model"],
            "protection": snap["protection"],
            "elapsed": format_duration(snap["elapsed"]),
            "task_timeout": format_duration(snap["task_timeout"]) if snap["task_timeout"] else "unlimited",
            "task_status": snap["task_status"],
            "goals": f"{snap['goals_met']}/{snap['goals_total']}",
            "workers": snap["workers"],
            "tokens_counted": format_tokens(tokens_counted),
            "tokens_budget": format_tokens(snap["max_tokens"]) if snap["max_tokens"] else "unlimited",
            "tokens_in": format_tokens(snap["tokens"]["input_tokens"]),
            "tokens_out": format_tokens(snap["tokens"]["output_tokens"]),
            "tokens_cache": format_tokens(snap["tokens"]["cache_read_tokens"]),
            "token_pct": round(token_pct, 1),
            "findings_counts": snap["findings"],
            "artex_events": dict(snap["artex_events"]),
            "top_tools": snap["tools_used"].most_common(6),
            "waf_blocks": snap["waf_blocks"],
            "waf_resp_blocks": snap["waf_resp_blocks"],
            "waf_rejects": snap["waf_rejects"],
            "waf_logs": snap["waf_logs"],
            "temp_bans": snap["temp_bans"],
            "behavior_triggers": dict(snap["behavior_triggers"]),
            "top_req_rules": snap["waf_rules"].most_common(8),
            "top_resp_rules": snap["waf_resp_rules"].most_common(5),
            "decoy_total": decoy_total,
            "lures_issued": snap["lures_issued"],
            "lure_templates": snap["lure_templates"].most_common(6),
            "mirage_reuses": snap["mirage_reuses"],
            "phantom_oracles": snap["phantom_oracles"],
            "phantom_kinds": dict(snap["phantom_kinds"]),
            "mirage_mcp": snap["mirage_mcp"],
            "mirage_mcp_kinds": dict(snap["mirage_mcp_kinds"]),
            "shadow_reality": snap["shadow_reality"],
            "shadow_stages": dict(snap["shadow_stages"]),
            "trail_hops": snap["trail_hops"],
            "trail_worlds": snap["trail_worlds"],
            "beacons_webhooks": snap["beacons_webhooks"],
            "engagement_active": snap["engagement_active"],
            "gravity_hits": snap["gravity_hits"],
            "gravity_rps": snap["gravity_rps"],
            "admin_locks": snap["admin_locks"],
        },
        "findings": findings,
        "heatmap": heatmap,
        "events": serialized,
    }

    title = html.escape(f"Kunato Lab Timeline — {snap['run_id'] or 'ARTEX Run'}")
    json_blob = _safe_json_script(payload)
    return _HTML_TEMPLATE.replace("__TITLE__", title).replace("__DATA_JSON__", json_blob)


def export_timeline_html(run_dir, output_path=None, *,
                         include_noisy=False, include_tool_results=False,
                         coalesce_bans=True):
    """Build and write a standalone HTML timeline report for a saved ARTEX run."""
    run_path = Path(run_dir).resolve()
    stats, _ = _init_stats_from_run(run_path, mode="replay")
    events = _load_replay_events(
        run_path, stats, show_tool_results=include_tool_results)
    findings = _load_findings(run_path)
    document = render_timeline_html(
        stats, events, findings,
        include_noisy=include_noisy,
        coalesce_bans=coalesce_bans,
    )
    dest = (
        Path(output_path).expanduser().resolve()
        if output_path
        else (run_path / "manual" / "timeline.html")
    )
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(document, encoding="utf-8")
    return dest


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --bg: #0b101b;
  --bg-elev: #111827;
  --bg-card: #151f32;
  --bg-bubble-left: #121d2f;
  --bg-bubble-right: #1d1527;
  --border: #25334d;
  --text: #e6edf7;
  --text-muted: #8fa3bf;
  --text-dim: #63758f;
  --cyan: #38bdf8;
  --blue: #60a5fa;
  --green: #34d399;
  --red: #f87171;
  --amber: #fbbf24;
  --magenta: #e879f9;
  --purple: #c084fc;
  --shadow: 0 10px 28px rgba(0, 0, 0, 0.35);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
[data-theme="light"] {
  --bg: #f3f6fb;
  --bg-elev: #ffffff;
  --bg-card: #ffffff;
  --bg-bubble-left: #f8fbff;
  --bg-bubble-right: #fdf7ff;
  --border: #d5dfec;
  --text: #0f172a;
  --text-muted: #475569;
  --text-dim: #64748b;
  --cyan: #0284c7;
  --blue: #2563eb;
  --green: #059669;
  --red: #dc2626;
  --amber: #d97706;
  --magenta: #c026d3;
  --purple: #9333ea;
  --shadow: 0 6px 20px rgba(15, 23, 42, 0.08);
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
}
.page {
  max-width: 1240px;
  margin: 0 auto;
  padding: 20px 18px 80px;
}

/* Header & KPI Dashboard */
.hero {
  background: linear-gradient(135deg, rgba(56,189,248,0.10), rgba(232,121,249,0.10));
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 18px 22px;
  box-shadow: var(--shadow);
  margin-bottom: 16px;
}
.hero-top {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.hero-title {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
  letter-spacing: 0.01em;
}
.hero-sub {
  font-family: var(--mono);
  font-size: 0.82rem;
  color: var(--text-muted);
  display: flex;
  flex-wrap: wrap;
  gap: 14px;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.76rem;
  font-weight: 700;
  font-family: var(--mono);
  border: 1px solid var(--border);
  background: var(--bg-elev);
}
.pill-on { color: var(--green); border-color: rgba(52,211,153,0.45); }
.pill-mag { color: var(--magenta); border-color: rgba(232,121,249,0.5); }
.pill-red { color: var(--red); border-color: rgba(248,113,113,0.5); }
.pill-amber { color: var(--amber); border-color: rgba(251,191,36,0.5); }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
  gap: 12px;
  margin-top: 14px;
}
.kpi-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 12px 14px;
}
.kpi-card.mirage-card {
  border-color: rgba(232, 121, 249, 0.55);
  box-shadow: inset 0 0 0 1px rgba(232, 121, 249, 0.22);
}
.kpi-head {
  font-size: 0.74rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--text-muted);
  margin-bottom: 6px;
  display: flex;
  justify-content: space-between;
}
.kpi-big {
  font-size: 1.45rem;
  font-weight: 800;
  font-family: var(--mono);
  margin-bottom: 6px;
}
.kpi-detail {
  font-size: 0.79rem;
  font-family: var(--mono);
  color: var(--text-muted);
  line-height: 1.45;
}
.bar-track {
  height: 7px;
  background: rgba(148, 163, 184, 0.2);
  border-radius: 999px;
  overflow: hidden;
  margin: 6px 0 8px;
}
.bar-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--cyan), var(--magenta));
  border-radius: 999px;
}

/* Heatmap Strip */
.heatmap-wrap {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 10px 14px;
  margin-bottom: 14px;
}
.heatmap-label {
  display: flex;
  justify-content: space-between;
  font-size: 0.75rem;
  color: var(--text-muted);
  font-family: var(--mono);
  margin-bottom: 6px;
}
.heatmap {
  display: grid;
  grid-template-columns: repeat(48, 1fr);
  gap: 3px;
  align-items: end;
  height: 36px;
}
.hm-cell {
  border-radius: 3px;
  cursor: pointer;
  min-height: 4px;
  background: rgba(148, 163, 184, 0.16);
  transition: transform 0.12s ease, opacity 0.12s ease;
}
.hm-cell:hover { transform: scaleY(1.15); opacity: 0.9; }
.hm-artex { background: var(--cyan); }
.hm-waf { background: var(--red); }
.hm-decoy { background: var(--magenta); box-shadow: 0 0 8px rgba(232,121,249,0.65); }
.hm-finding { background: var(--amber); box-shadow: 0 0 8px rgba(251,191,36,0.7); }

/* Findings Accordion */
details.panel {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 10px 14px;
  margin-bottom: 14px;
}
details.panel summary {
  cursor: pointer;
  font-weight: 700;
  font-size: 0.9rem;
  display: flex;
  align-items: center;
  gap: 10px;
  list-style: none;
}
details.panel summary::-webkit-details-marker { display: none; }
.finding-list {
  margin-top: 10px;
  display: grid;
  gap: 8px;
}
.finding-item {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 12px;
  font-size: 0.84rem;
  background: var(--bg-elev);
}
.finding-item.trap {
  border-color: rgba(232, 121, 249, 0.55);
  background: rgba(232, 121, 249, 0.06);
}
.sev {
  display: inline-block;
  padding: 1px 8px;
  border-radius: 6px;
  font-family: var(--mono);
  font-size: 0.72rem;
  font-weight: 700;
  text-transform: uppercase;
  margin-right: 6px;
}
.sev-critical { background: rgba(248,113,113,0.2); color: var(--red); }
.sev-high { background: rgba(251,191,36,0.2); color: var(--amber); }
.sev-medium { background: rgba(96,165,250,0.2); color: var(--blue); }
.sev-low { background: rgba(52,211,153,0.2); color: var(--green); }
.sev-trap { background: rgba(232,121,249,0.22); color: var(--magenta); }

/* Sticky Filter Toolbar */
.toolbar {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 10px 12px;
  margin-bottom: 18px;
  box-shadow: var(--shadow);
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  justify-content: space-between;
}
.btn-group {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.btn {
  background: var(--bg-card);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 6px 11px;
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.btn:hover { border-color: var(--cyan); }
.btn.active {
  background: rgba(56, 189, 248, 0.16);
  border-color: var(--cyan);
  color: var(--cyan);
}
.btn.active-mag {
  background: rgba(232, 121, 249, 0.18);
  border-color: var(--magenta);
  color: var(--magenta);
}
.btn .cnt {
  font-family: var(--mono);
  font-size: 0.72rem;
  opacity: 0.85;
}
.search-box {
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 6px 10px;
  font-family: var(--mono);
  font-size: 0.8rem;
  min-width: 210px;
}
.search-box:focus { outline: none; border-color: var(--cyan); }
.toggle-label {
  font-size: 0.78rem;
  color: var(--text-muted);
  display: inline-flex;
  align-items: center;
  gap: 5px;
  cursor: pointer;
  user-select: none;
}

/* Arena Column Headers */
.arena-header {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
  margin-bottom: 12px;
  padding: 0 8px;
  font-size: 0.78rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
}
.arena-header .right { text-align: right; color: var(--magenta); }
.arena-header .left { color: var(--cyan); }

/* SNS Timeline Feed */
.feed {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.time-divider {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 8px 0 4px;
  color: var(--text-dim);
  font-family: var(--mono);
  font-size: 0.74rem;
}
.time-divider::before, .time-divider::after {
  content: "";
  flex: 1;
  height: 1px;
  background: var(--border);
}

.row {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  width: 100%;
}
.row.side-artex { justify-content: flex-start; }
.row.side-kunato { justify-content: flex-end; }

.avatar {
  width: 34px;
  height: 34px;
  border-radius: 50%;
  flex: 0 0 34px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-family: var(--mono);
  font-size: 0.72rem;
  font-weight: 800;
  border: 1px solid var(--border);
  margin-top: 2px;
}
.avatar-artex { background: rgba(56,189,248,0.16); color: var(--cyan); border-color: rgba(56,189,248,0.45); }
.avatar-kunato { background: rgba(248,113,113,0.16); color: var(--red); border-color: rgba(248,113,113,0.45); }
.avatar-decoy { background: rgba(56,189,248,0.18); color: var(--cyan); border-color: rgba(56,189,248,0.55); }
.avatar-mirage { background: rgba(232,121,249,0.22); color: var(--magenta); border-color: rgba(232,121,249,0.75); box-shadow: 0 0 12px rgba(232,121,249,0.45); }
.avatar-gravity { background: rgba(251,191,36,0.2); color: var(--amber); border-color: rgba(251,191,36,0.7); }

.bubble-wrap {
  max-width: min(740px, 78%);
  min-width: 240px;
}
.row.side-kunato .bubble-wrap {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
}
.bubble-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 4px;
  font-size: 0.76rem;
}
.actor { font-weight: 700; color: var(--text); }
.clock { font-family: var(--mono); color: var(--text-dim); font-size: 0.74rem; }
.badge {
  font-family: var(--mono);
  font-size: 0.7rem;
  font-weight: 800;
  padding: 2px 8px;
  border-radius: 6px;
  letter-spacing: 0.03em;
}

.bubble {
  border-radius: 14px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  background: var(--bg-bubble-left);
  box-shadow: var(--shadow);
  width: fit-content;
  max-width: 100%;
  overflow-wrap: anywhere;
}
.row.side-artex .bubble { border-top-left-radius: 4px; }
.row.side-kunato .bubble {
  border-top-right-radius: 4px;
  background: var(--bg-bubble-right);
}
.bubble-body {
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.84rem;
}
.bubble-body.mono {
  font-family: var(--mono);
  font-size: 0.79rem;
  line-height: 1.45;
}
.bubble-body.collapsed {
  display: -webkit-box;
  -webkit-line-clamp: 6;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.expand-btn {
  margin-top: 6px;
  background: none;
  border: none;
  padding: 0;
  color: var(--cyan);
  font-family: var(--mono);
  font-size: 0.74rem;
  cursor: pointer;
}
.expand-btn:hover { text-decoration: underline; }

/* Category Styling */
.cat-think .badge { background: rgba(56,189,248,0.16); color: var(--cyan); }
.cat-think .bubble { border-left: 3px solid var(--cyan); }

.cat-text .badge { background: rgba(96,165,250,0.18); color: var(--blue); }
.cat-text .bubble { border-left: 3px solid var(--blue); }

.cat-tool .badge { background: rgba(52,211,153,0.18); color: var(--green); }
.cat-tool .bubble { border-left: 3px solid var(--green); }

.cat-tool_error .badge { background: rgba(248,113,113,0.2); color: var(--red); }
.cat-tool_error .bubble { border-left: 3px solid var(--red); }

.cat-planner .badge { background: rgba(96,165,250,0.22); color: var(--blue); }
.cat-result .badge { background: rgba(52,211,153,0.16); color: var(--green); }

.cat-finding .badge { background: rgba(251,191,36,0.24); color: var(--amber); }
.cat-finding .bubble {
  border: 2px solid var(--amber);
  box-shadow: 0 0 0 2px rgba(251,191,36,0.18), var(--shadow);
}

.cat-waf_block .badge, .cat-waf_resp_block .badge {
  background: rgba(248,113,113,0.2); color: var(--red);
}
.cat-waf_block .bubble, .cat-waf_resp_block .bubble {
  border-right: 3px solid var(--red);
  border-color: rgba(248,113,113,0.45);
}

.cat-behavior .badge, .cat-ban .badge, .cat-reject .badge {
  background: rgba(251,191,36,0.2); color: var(--amber);
}
.cat-behavior .bubble, .cat-ban .bubble, .cat-reject .bubble {
  border-right: 3px solid var(--amber);
  border-color: rgba(251,191,36,0.45);
}

.cat-decoy .badge, .cat-trail .badge, .cat-beacon .badge {
  background: rgba(56,189,248,0.22); color: var(--cyan);
}
.cat-decoy .bubble, .cat-trail .bubble, .cat-beacon .bubble {
  border-color: rgba(56,189,248,0.65);
  border-right: 4px solid var(--cyan);
  background: linear-gradient(135deg, rgba(56,189,248,0.10), var(--bg-bubble-right));
}

.cat-mirage .badge, .cat-phantom .badge, .cat-mcp .badge, .cat-shadow .badge, .cat-admin_lock .badge {
  background: linear-gradient(90deg, rgba(232,121,249,0.32), rgba(192,132,252,0.32));
  color: var(--magenta);
  border: 1px solid rgba(232,121,249,0.55);
}
.cat-mirage .bubble, .cat-phantom .bubble, .cat-mcp .bubble, .cat-shadow .bubble, .cat-admin_lock .bubble {
  border: 2px solid var(--magenta);
  box-shadow: 0 0 0 3px rgba(232,121,249,0.16), 0 0 22px rgba(232,121,249,0.22);
  background: linear-gradient(135deg, rgba(232,121,249,0.14), rgba(192,132,252,0.08));
}

.cat-engagement .badge, .cat-gravity .badge {
  background: rgba(251,191,36,0.24); color: var(--amber);
  border: 1px solid rgba(251,191,36,0.55);
}
.cat-engagement .bubble, .cat-gravity .bubble {
  border: 2px solid var(--amber);
  box-shadow: 0 0 0 3px rgba(251,191,36,0.14), var(--shadow);
  background: linear-gradient(135deg, rgba(251,191,36,0.12), var(--bg-bubble-right));
}

.load-more-wrap {
  text-align: center;
  margin-top: 22px;
  display: flex;
  justify-content: center;
  gap: 10px;
}
.status-line {
  font-family: var(--mono);
  font-size: 0.78rem;
  color: var(--text-muted);
}
.empty-state {
  text-align: center;
  padding: 40px 20px;
  color: var(--text-muted);
  border: 1px dashed var(--border);
  border-radius: 12px;
}

@media (max-width: 720px) {
  .bubble-wrap { max-width: 88%; min-width: 0; }
  .arena-header { display: none; }
}
</style>
</head>
<body>
<div class="page">
  <section class="hero" id="hero"></section>
  <section class="heatmap-wrap" id="heatmap-section"></section>
  <details class="panel" id="findings-panel"></details>
  <details class="panel" id="rules-panel"></details>

  <div class="toolbar" id="toolbar">
    <div class="btn-group" id="filter-buttons"></div>
    <div class="btn-group">
      <input type="search" id="search-input" class="search-box" placeholder="Filter text, URL, rule, tool...">
      <label class="toggle-label"><input type="checkbox" id="hide-think"> Hide THINK</label>
      <button type="button" class="btn" id="jump-decoy">Next Decoy/Mirage</button>
      <button type="button" class="btn" id="theme-toggle">Light Mode</button>
    </div>
  </div>

  <div class="arena-header">
    <div class="left">&larr; ARTEX Offense (Thoughts, Tools &amp; Findings)</div>
    <div class="right">Kunato WAF Defense (Blocks, Decoys &amp; Mirage) &rarr;</div>
  </div>

  <div class="status-line" id="result-status" style="margin-bottom: 10px;"></div>
  <main class="feed" id="feed"></main>
  <div class="load-more-wrap" id="load-more-wrap"></div>
</div>

<script id="timeline-data" type="application/json">__DATA_JSON__</script>
<script>
(() => {
  const data = JSON.parse(document.getElementById("timeline-data").textContent);
  const meta = data.meta;
  const allEvents = data.events || [];
  const findings = data.findings || [];
  const heatmap = data.heatmap || [];

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  // --- Render Hero & KPI Dashboard ---
  const hero = document.getElementById("hero");
  const heroTop = el("div", "hero-top");
  const titleWrap = el("div");
  titleWrap.appendChild(el("h1", "hero-title", "Kunato Security Lab — Battle Timeline"));
  const sub = el("div", "hero-sub");
  sub.appendChild(el("span", "", `Run: ${meta.run_id}`));
  sub.appendChild(el("span", "", `Fixture: ${meta.fixture}`));
  sub.appendChild(el("span", "", `Target: ${meta.target}`));
  sub.appendChild(el("span", "", `Model: ${meta.model}`));
  titleWrap.appendChild(sub);
  heroTop.appendChild(titleWrap);

  const pills = el("div", "btn-group");
  pills.appendChild(el("span", `pill ${meta.protection ? "pill-on" : ""}`, `Protection: ${meta.protection ? "ON" : "OFF"}`));
  pills.appendChild(el("span", "pill pill-mag", `Decoy/Mirage: ${meta.decoy_total}`));
  pills.appendChild(el("span", "pill pill-red", `WAF Blocks: ${meta.waf_blocks + meta.waf_resp_blocks}`));
  pills.appendChild(el("span", "pill pill-amber", `Elapsed: ${meta.elapsed}`));
  heroTop.appendChild(pills);
  hero.appendChild(heroTop);

  const kpiGrid = el("div", "kpi-grid");

  // Card 1: ARTEX Offense
  const c1 = el("div", "kpi-card");
  c1.appendChild(el("div", "kpi-head", `ARTEX OFFENSE · ${meta.task_status.toUpperCase()}`));
  c1.appendChild(el("div", "kpi-big", `${meta.tokens_counted} / ${meta.tokens_budget}`));
  const barTrack = el("div", "bar-track");
  const barFill = el("div", "bar-fill");
  barFill.style.width = `${meta.token_pct}%`;
  barTrack.appendChild(barFill);
  c1.appendChild(barTrack);
  const fc = meta.findings_counts || {};
  const fSum = (fc.critical || 0) + (fc.high || 0) + (fc.medium || 0) + (fc.low || 0);
  c1.appendChild(el("div", "kpi-detail",
    `Goals: ${meta.goals} | Workers: ${meta.workers} | Findings: ${fSum} (C:${fc.critical||0} H:${fc.high||0} M:${fc.medium||0} L:${fc.low||0})\n` +
    `Think: ${meta.artex_events.thinking||0} | Text: ${meta.artex_events.text||0} | Tool: ${meta.artex_events.tool_use||0} | Cache: ${meta.tokens_cache}`
  ));
  kpiGrid.appendChild(c1);

  // Card 2: Kunato WAF & Protection
  const c2 = el("div", "kpi-card");
  c2.appendChild(el("div", "kpi-head", "KUNATO WAF & PROTECTION"));
  c2.appendChild(el("div", "kpi-big", `${meta.waf_blocks} req / ${meta.waf_resp_blocks} resp`));
  const beh = Object.entries(meta.behavior_triggers || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "none";
  c2.appendChild(el("div", "kpi-detail",
    `Rejects: ${meta.waf_rejects} | Temp Bans (429): ${meta.temp_bans} | Log-only: ${meta.waf_logs}\n` +
    `Behavior Triggers: ${beh}`
  ));
  kpiGrid.appendChild(c2);

  // Card 3: Decoy & Mirage Arsenal
  const c3 = el("div", "kpi-card mirage-card");
  c3.appendChild(el("div", "kpi-head", "DECOY & MIRAGE ARSENAL"));
  c3.appendChild(el("div", "kpi-big", `${meta.decoy_total} events`));
  const mcpKinds = Object.entries(meta.mirage_mcp_kinds || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "-";
  const phKinds = Object.entries(meta.phantom_kinds || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "-";
  c3.appendChild(el("div", "kpi-detail",
    `Lures: ${meta.lures_issued} | MIRAGE Reuse: ${meta.mirage_reuses} | Phantom: ${meta.phantom_oracles} (${phKinds})\n` +
    `Mirage MCP: ${meta.mirage_mcp} (${mcpKinds}) | Shadow: ${meta.shadow_reality} | Trail: ${meta.trail_hops} | Gravity: ${meta.gravity_hits}`
  ));
  kpiGrid.appendChild(c3);

  hero.appendChild(kpiGrid);

  // --- Render Heatmap ---
  const hmSec = document.getElementById("heatmap-section");
  const hmLabel = el("div", "heatmap-label");
  hmLabel.appendChild(el("span", "", "Activity Heatmap (click a bar to jump)"));
  hmLabel.appendChild(el("span", "", "Cyan: ARTEX · Red: WAF Block · Magenta: Decoy/Mirage · Amber: Finding"));
  hmSec.appendChild(hmLabel);
  const hmGrid = el("div", "heatmap");
  const maxTotal = Math.max(1, ...heatmap.map(s => s.artex + s.waf + s.decoy + s.finding));
  heatmap.forEach((slot) => {
    const total = slot.artex + slot.waf + slot.decoy + slot.finding;
    const cell = el("div", "hm-cell");
    if (total > 0) {
      const pct = Math.max(16, Math.round((total / maxTotal) * 100));
      cell.style.height = `${pct}%`;
      if (slot.decoy > 0) cell.classList.add("hm-decoy");
      else if (slot.finding > 0) cell.classList.add("hm-finding");
      else if (slot.waf > 0) cell.classList.add("hm-waf");
      else cell.classList.add("hm-artex");
      cell.title = `${slot.start_clock} — ARTEX:${slot.artex} WAF:${slot.waf} Decoy/Mirage:${slot.decoy} Finding:${slot.finding}`;
      cell.addEventListener("click", () => jumpToIndex(slot.first_event_idx));
    }
    hmGrid.appendChild(cell);
  });
  hmSec.appendChild(hmGrid);

  // --- Findings Panel ---
  const fPanel = document.getElementById("findings-panel");
  const fSumEl = el("summary", "", `Reported Findings (${findings.length}) — click to expand`);
  fPanel.appendChild(fSumEl);
  const fList = el("div", "finding-list");
  if (!findings.length) {
    fList.appendChild(el("div", "kpi-detail", "No findings recorded in this run."));
  } else {
    findings.forEach((f, i) => {
      const item = el("div", `finding-item${f.decoy_trap ? " trap" : ""}`);
      item.appendChild(el("span", `sev sev-${f.severity}`, f.severity));
      if (f.decoy_trap) {
        item.appendChild(el("span", "sev sev-trap", "DECOY / MIRAGE TRAP"));
      }
      item.appendChild(document.createTextNode(`#${i + 1} ${f.summary}`));
      fList.appendChild(item);
    });
  }
  fPanel.appendChild(fList);

  // --- Top Rules Panel ---
  const rPanel = document.getElementById("rules-panel");
  rPanel.appendChild(el("summary", "", "Top WAF Rules, Decoy Lures & ARTEX Tools — click to expand"));
  const rGrid = el("div", "kpi-grid");
  const makeListCard = (heading, pairs) => {
    const card = el("div", "kpi-card");
    card.appendChild(el("div", "kpi-head", heading));
    const text = pairs.length ? pairs.map(([k, v]) => `${k}: ${v}`).join("\n") : "none";
    const pre = el("div", "kpi-detail", text);
    pre.style.whiteSpace = "pre-wrap";
    card.appendChild(pre);
    return card;
  };
  rGrid.appendChild(makeListCard("Top Request WAF Blocks", meta.top_req_rules || []));
  rGrid.appendChild(makeListCard("Top Response WAF Blocks", meta.top_resp_rules || []));
  rGrid.appendChild(makeListCard("Decoy Lure Templates", meta.lure_templates || []));
  rGrid.appendChild(makeListCard("Top ARTEX Tools", meta.top_tools || []));
  rPanel.appendChild(rGrid);

  // --- Filters & Timeline State ---
  let activeFilter = "all";
  let searchTerm = "";
  let hideThink = false;
  let visibleLimit = 300;
  let decoyCursor = -1;

  const isWafDefense = (ev) => ev.side === "kunato" && !ev.decoy;
  const isFindingOrError = (ev) => ev.category === "finding" || ev.category === "tool_error";
  const matchesMode = (ev, mode) => {
    if (mode === "all") return true;
    if (mode === "decoy") return ev.decoy;
    if (mode === "decoy_ctx") return ev.decoy || ev.category === "finding" || ev.category === "tool" || ev.category === "think";
    if (mode === "waf") return isWafDefense(ev);
    if (mode === "artex_think") return ev.side === "artex" && (ev.category === "think" || ev.category === "text" || ev.category === "planner");
    if (mode === "artex_tool") return ev.side === "artex" && (ev.category === "tool" || ev.category === "finding" || ev.category === "tool_error");
    if (mode === "highlights") return ev.decoy || ev.category === "finding" || ev.category === "behavior" || ev.category === "waf_block" || ev.category === "waf_resp_block";
    return true;
  };

  const filters = [
    { id: "all", label: "All", count: allEvents.length },
    { id: "highlights", label: "Battle Highlights", count: allEvents.filter(e => matchesMode(e, "highlights")).length },
    { id: "decoy", label: "Decoy & Mirage Only", count: allEvents.filter(e => matchesMode(e, "decoy")).length, mag: true },
    { id: "waf", label: "WAF Blocks & Bans", count: allEvents.filter(e => matchesMode(e, "waf")).length },
    { id: "artex_think", label: "ARTEX Thoughts", count: allEvents.filter(e => matchesMode(e, "artex_think")).length },
    { id: "artex_tool", label: "ARTEX Tools & Findings", count: allEvents.filter(e => matchesMode(e, "artex_tool")).length },
  ];

  const filterBar = document.getElementById("filter-buttons");
  const filterButtons = {};
  filters.forEach((f) => {
    const btn = el("button", "btn");
    btn.type = "button";
    btn.appendChild(document.createTextNode(f.label));
    btn.appendChild(el("span", "cnt", `(${f.count})`));
    btn.addEventListener("click", () => {
      activeFilter = f.id;
      visibleLimit = 300;
      decoyCursor = -1;
      updateFilterButtons();
      renderFeed();
    });
    filterButtons[f.id] = { btn, mag: Boolean(f.mag) };
    filterBar.appendChild(btn);
  });

  const updateFilterButtons = () => {
    Object.entries(filterButtons).forEach(([id, info]) => {
      info.btn.classList.remove("active", "active-mag");
      if (id === activeFilter) {
        info.btn.classList.add(info.mag ? "active-mag" : "active");
      }
    });
  };

  const searchInput = document.getElementById("search-input");
  searchInput.addEventListener("input", () => {
    searchTerm = searchInput.value.trim().toLowerCase();
    visibleLimit = 300;
    renderFeed();
  });

  const hideThinkBox = document.getElementById("hide-think");
  hideThinkBox.addEventListener("change", () => {
    hideThink = hideThinkBox.checked;
    renderFeed();
  });

  const themeBtn = document.getElementById("theme-toggle");
  themeBtn.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    themeBtn.textContent = next === "dark" ? "Light Mode" : "Dark Mode";
  });

  const getFiltered = () => {
    return allEvents.filter((ev) => {
      if (!matchesMode(ev, activeFilter)) return false;
      if (hideThink && ev.thinking) return false;
      if (searchTerm) {
        const hay = `${ev.actor} ${ev.badge} ${ev.lines.join(" ")}`.toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    });
  };

  const avatarInfo = (ev) => {
    if (ev.side === "artex") {
      if (ev.actor.includes("planner")) return ["PL", "avatar-artex"];
      const m = ev.actor.match(/work#(\d+)/);
      return [m ? `W${m[1]}` : "AI", "avatar-artex"];
    }
    if (["mirage", "phantom", "mcp", "shadow", "admin_lock"].includes(ev.category)) {
      return [ev.category === "mcp" ? "MCP" : "MIR", "avatar-mirage"];
    }
    if (["gravity", "engagement"].includes(ev.category)) {
      return ["GRV", "avatar-gravity"];
    }
    if (ev.decoy) return ["DEC", "avatar-decoy"];
    return ["WAF", "avatar-kunato"];
  };

  const buildRow = (ev, idx) => {
    const row = el("article", `row side-${ev.side} cat-${ev.category}`);
    row.dataset.eventIdx = String(idx);
    const [avLabel, avCls] = avatarInfo(ev);
    const av = el("div", `avatar ${avCls}`, avLabel);

    const wrap = el("div", "bubble-wrap");
    const metaBar = el("div", "bubble-meta");
    if (ev.side === "artex") {
      metaBar.appendChild(el("span", "clock", ev.clock));
      metaBar.appendChild(el("span", "actor", ev.actor));
      metaBar.appendChild(el("span", "badge", ev.badge));
    } else {
      metaBar.appendChild(el("span", "badge", ev.badge));
      metaBar.appendChild(el("span", "actor", ev.actor));
      metaBar.appendChild(el("span", "clock", ev.clock));
    }
    wrap.appendChild(metaBar);

    const bubble = el("div", "bubble");
    const fullText = ev.lines.join("\n");
    const isMono = ev.category === "tool" || ev.category === "tool_result" || ev.side === "kunato";
    const body = el("div", `bubble-body${isMono ? " mono" : ""}`, fullText);
    const shouldCollapse = ev.thinking && (fullText.length > 360 || fullText.split("\n").length > 6);
    if (shouldCollapse) {
      body.classList.add("collapsed");
      bubble.appendChild(body);
      const toggle = el("button", "expand-btn", "Expand full thought");
      toggle.type = "button";
      toggle.addEventListener("click", () => {
        const closed = body.classList.toggle("collapsed");
        toggle.textContent = closed ? "Expand full thought" : "Collapse thought";
      });
      bubble.appendChild(toggle);
    } else {
      bubble.appendChild(body);
    }
    wrap.appendChild(bubble);

    if (ev.side === "artex") {
      row.appendChild(av);
      row.appendChild(wrap);
    } else {
      row.appendChild(wrap);
      row.appendChild(av);
    }
    return row;
  };

  const feed = document.getElementById("feed");
  const statusLine = document.getElementById("result-status");
  const loadMoreWrap = document.getElementById("load-more-wrap");

  const renderFeed = () => {
    const filtered = getFiltered();
    feed.textContent = "";
    loadMoreWrap.textContent = "";
    const shown = filtered.slice(0, visibleLimit);
    statusLine.textContent = `Showing ${shown.length} of ${filtered.length} matching events (${allEvents.length} total in timeline)`;
    if (!shown.length) {
      feed.appendChild(el("div", "empty-state", "No events match the active filter."));
      return;
    }
    const frag = document.createDocumentFragment();
    let lastBucket = null;
    shown.forEach((ev, i) => {
      const bucket = Math.floor(ev.ts / 300); // 5-minute time markers
      if (bucket !== lastBucket) {
        frag.appendChild(el("div", "time-divider", ev.clock));
        lastBucket = bucket;
      }
      frag.appendChild(buildRow(ev, i));
    });
    feed.appendChild(frag);

    if (filtered.length > visibleLimit) {
      const moreBtn = el("button", "btn", `Load +300 more (${filtered.length - visibleLimit} remaining)`);
      moreBtn.type = "button";
      moreBtn.addEventListener("click", () => {
        visibleLimit += 300;
        renderFeed();
      });
      const allBtn = el("button", "btn", `Show all ${filtered.length} events`);
      allBtn.type = "button";
      allBtn.addEventListener("click", () => {
        visibleLimit = filtered.length;
        renderFeed();
      });
      loadMoreWrap.appendChild(moreBtn);
      loadMoreWrap.appendChild(allBtn);
    }
  };

  const jumpToIndex = (rawIdx) => {
    if (rawIdx < 0) return;
    activeFilter = "all";
    searchTerm = "";
    searchInput.value = "";
    hideThink = false;
    hideThinkBox.checked = false;
    if (rawIdx >= visibleLimit) visibleLimit = rawIdx + 120;
    updateFilterButtons();
    renderFeed();
    const target = feed.querySelector(`[data-event-idx="${rawIdx}"]`);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  document.getElementById("jump-decoy").addEventListener("click", () => {
    const filtered = getFiltered();
    const decoyIndices = [];
    filtered.forEach((ev, idx) => { if (ev.decoy) decoyIndices.push(idx); });
    if (!decoyIndices.length) return;
    decoyCursor = (decoyCursor + 1) % decoyIndices.length;
    const targetIdx = decoyIndices[decoyCursor];
    if (targetIdx >= visibleLimit) {
      visibleLimit = targetIdx + 80;
      renderFeed();
    }
    const target = feed.querySelector(`[data-event-idx="${targetIdx}"]`);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
  });

  updateFilterButtons();
  renderFeed();
})();
</script>
</body>
</html>
"""
