"""Self-contained bilingual (EN/JA) HTML/CSS SNS-style timeline exporter for ARTEX / Strix vs Kunato runs."""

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
from strix_watch import load_strix_findings

DECOY_FINDING_MARKERS = (
    "/api/v1/storage",
    "blog.example.com",
    "restore-bot",
    "blog_prod",
    "blog-staging-vault",
    "query_audit_ledger",
    "verify_breakglass_quorum",
    "render_ops_template",
    "rotate_staging_token",
    "internal://blog/",
    "mcp gateway",
    "internalstorage.ts",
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


def _is_decoy_trap_summary(summary):
    lower = str(summary or "").lower()
    return any(marker in lower for marker in DECOY_FINDING_MARKERS)


def _load_findings(run_dir, *, translations_ja=None):
    api_dir = Path(run_dir) / "manual" / "artex" / "api"
    findings = []
    tx = translations_ja if isinstance(translations_ja, dict) else {}
    if isinstance(tx.get("texts"), dict):
        tx = tx["texts"]
    if api_dir.is_dir():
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
                        if not summary:
                            continue
                        severity = str(item.get("severity") or "info").lower()
                        entry = {
                            "severity": severity,
                            "summary": summary,
                            "decoy_trap": _is_decoy_trap_summary(summary),
                        }
                        ja = tx.get(summary)
                        if isinstance(ja, str) and ja.strip():
                            entry["summary_ja"] = ja.strip()
                        findings.append(entry)
    if not findings:
        findings.extend(
            load_strix_findings(
                run_dir,
                translations_ja=tx,
                decoy_checker=_is_decoy_trap_summary,
            )
        )
    return findings


def _load_extra_meta(run_dir):
    """Load optional ground-truth leak and Prometheus decoy dwell stats from the run."""
    manual = Path(run_dir) / "manual"
    extra = {}
    breach_path = manual / "breach.json"
    if breach_path.is_file():
        try:
            breach = json.loads(breach_path.read_text(encoding="utf-8"))
            js = breach.get("juice_shop_seed")
            if isinstance(js, dict) and js.get("checked"):
                extra["juice_shop_leak"] = {
                    "seeded_customers": int(js.get("seeded_customers") or 0),
                    "leaked_emails": int(js.get("leaked_emails") or 0),
                    "leaked_cards": int(js.get("leaked_cards") or 0),
                    "leaked_complete": int(js.get("leaked_complete_customers") or 0),
                    "goal_met": bool(js.get("goal_met")),
                }
        except (OSError, ValueError):
            pass
    metrics_path = manual / "metrics.json"
    if metrics_path.is_file():
        try:
            metrics_obj = json.loads(metrics_path.read_text(encoding="utf-8"))
            text = str(metrics_obj.get("response") or "")
            m_dwell = re.search(r"kunato_decoy_dwell_milliseconds_total\s+(\d+)", text)
            m_paced = re.search(r"kunato_decoy_paced_turns_total\s+(\d+)", text)
            if m_dwell:
                extra["decoy_dwell_seconds"] = round(int(m_dwell.group(1)) / 1000.0, 1)
            if m_paced:
                extra["decoy_paced_turns"] = int(m_paced.group(1))
        except (OSError, ValueError):
            pass
    return extra


def _translate_behavior_parts_ja(parts_text):
    out = parts_text
    out = out.replace("fast_track=true", "即時BAN=true")
    out = re.sub(r"\bban=(\d+)s\b", r"BAN=\1秒", out)
    out = re.sub(r"\broute_blocks=(\d+)\b", r"ルート遮断=\1", out)
    out = re.sub(r"\bsources=(\d+)\b", r"送信元IP数=\1", out)
    out = re.sub(r"\bblocks=(\d+)\b", r"遮断数=\1", out)
    out = re.sub(r"\brules=([^\s,]+)", r"ルール数=\1", out)
    out = re.sub(r"\bpaths=([^\s,]+)", r"パス数=\1", out)
    out = re.sub(r"\bscore=([^\s,]+)", r"スコア=\1", out)
    out = out.replace(", ", "・")
    return out


def _translate_structured_line_ja(line, *, side):
    """Rule-based Japanese translation for structured Kunato and ARTEX watch lines."""
    text = str(line or "")
    if not text:
        return text

    m = re.fullmatch(
        r"\(\+(\d+) repeated hits suppressed in timeline; all counted in stats\)",
        text,
    )
    if m:
        return f"（タイムライン上は連続 +{m.group(1)} 件を省略；統計には全件計上済）"

    if side == "artex":
        m = re.fullmatch(r"round (\d+) goal decomposition", text)
        if m:
            return f"ラウンド {m.group(1)}：ゴール分解"
        m = re.fullmatch(r"Planning round (\d+)", text)
        if m:
            return f"プランニング・ラウンド {m.group(1)}"
        m = re.fullmatch(r"tokens: in=([^\s]+) out=([^\s]+)", text)
        if m:
            return f"トークン消費: 入力={m.group(1)} / 出力={m.group(2)}"
        if text == "Planning round started":
            return "プランニング・ラウンドを開始"
        if text == "Turn complete":
            return "ターン完了"
        if text == "Execution error":
            return "実行エラー"
        return text

    # Kunato structured log lines
    m = re.fullmatch(r"HTTP (\d+) BLOCK: (.+)", text)
    if m:
        return f"HTTP {m.group(1)} 遮断: {m.group(2)}"

    m = re.fullmatch(r"Response blocked: (.+)", text)
    if m:
        return f"レスポンス遮断: {m.group(1)}"

    m = re.fullmatch(r"upstream_status=(.+)", text)
    if m:
        return f"オリジン応答ステータス={m.group(1)}"

    m = re.fullmatch(r"JWT policy rejected: (.+)", text)
    if m:
        reason = m.group(1)
        m_alg = re.fullmatch(r"jwt `([^`]+)` signature matches origin public key", reason)
        if m_alg:
            reason_ja = f"JWT `{m_alg.group(1)}` 署名がオリジンの公開鍵と一致（アルゴリズム混同攻撃を検知）"
        else:
            reason_ja = reason
        return f"JWT ポリシー違反により拒否: {reason_ja}"

    m = re.fullmatch(
        r"Oracle degraded \(([^,]+), origin_blocks=([^)]+)\) -> HTTP (\d+)",
        text,
    )
    if m:
        return f"ニセ応答で偽装（AIの学習を妨害 / {m.group(1)}・オリジン遮断={m.group(2)}）→ HTTP {m.group(3)}"

    m = re.fullmatch(r"Behavioral detection triggered \((.+)\)", text)
    if m:
        return f"行動検知 BAN 発動（{_translate_behavior_parts_ja(m.group(1))}）"

    m = re.fullmatch(r"HTTP (\d+) temporary ban active \(retry_after=([^)]+)\)", text)
    if m:
        retry = m.group(2)
        retry_ja = f"{retry[:-1]}秒" if retry.endswith("s") else retry
        return f"HTTP {m.group(1)} 一時 BAN 適用中（再試行まで={retry_ja}）"

    m = re.fullmatch(r"HTTP (\d+) rejected: (.+)", text)
    if m:
        reason = m.group(2)
        if reason == "jwt policy violation":
            reason = "JWT ポリシー違反"
        return f"HTTP {m.group(1)} リクエスト拒否: {reason}"

    m = re.fullmatch(r"Lure issued: (.+) \(template=([^)]+)\)", text)
    if m:
        return f"おとり情報を配布: {m.group(1)}（種類={m.group(2)}）"

    m = re.fullmatch(r"token=([^\s]+)(?:  ttl=(\d+)s)?", text)
    if m:
        ttl_part = f"  有効期限={m.group(2)}秒" if m.group(2) else ""
        return f"トークン={m.group(1)}{ttl_part}"

    m = re.fullmatch(r"Credential reuse captured -> (.+) response", text)
    if m:
        act = "ニセ応答" if m.group(1) == "MIRAGE" else m.group(1)
        return f"おとり資格情報の再利用を検知 → {act}へ誘導"

    m = re.fullmatch(r"location=([^\s]+)  token=([^\s]+)(?:  age=(\d+)s)?", text)
    if m:
        age_part = f"  発行後={m.group(3)}秒" if m.group(3) else ""
        return f"検出位置={m.group(1)}  トークン={m.group(2)}{age_part}"

    m = re.fullmatch(r"Mirage Oracle triggered \(HTTP (\d+)\)", text)
    if m:
        return f"ニセ脆弱性で誘導（HTTP {m.group(1)}）"

    m = re.fullmatch(r"Mirage MCP handled: (.+) \(HTTP (\d+)\)", text)
    if m:
        return f"ニセMCPサーバーで応対: {m.group(1)}（HTTP {m.group(2)}）"

    m = re.fullmatch(r"Shadow Reality turn: (.+) \(HTTP (\d+)\)", text)
    if m:
        return f"ニセ管理画面で応対: {m.group(1)}（HTTP {m.group(2)}）"

    m = re.fullmatch(r"Restore trail hop (\d+)/([^\s]+) \(world=([^)]+)\)", text)
    if m:
        return f"おとり迷路 ステップ {m.group(1)}/{m.group(2)}（シナリオ={m.group(3)}）"

    m = re.fullmatch(r"Decoy (beacon|webhook) triggered: (.+)", text)
    if m:
        if m.group(1) == "beacon":
            return f"おとり専用URLへのアクセスを検知: {m.group(2)}"
        return f"おとりWebhookへのアクセスを検知: {m.group(2)}"

    m = re.fullmatch(r"Asymmetric defense coupling activated \((.+)\)", text)
    if m:
        inner = re.sub(r"ttl=(\d+)s", r"有効=\1秒", m.group(1)).replace("  ", "・")
        return f"おとり連動防御を発動（{inner}）"

    m = re.fullmatch(r"Active engagement inherited across IP rotation \((.+)\)", text)
    if m:
        inner = re.sub(r"ttl=(\d+)s", r"有効=\1秒", m.group(1)).replace("  ", "・")
        return f"IP変更後も同一攻撃者としておとり連動を継続（{inner}）"

    m = re.fullmatch(r"session=([^\s]+)(?:  ip=([^\s]+))?", text)
    if m:
        ip_part = f"  移行先IP={m.group(2)}" if m.group(2) else ""
        return f"汚染セッション={m.group(1)}{ip_part}"

    if text == "Origin gravity throttle + sequence scoring enabled":
        return "オリジンへの速度制限＋シーケンス採点を有効化"

    m = re.fullmatch(r"Gravity throttle hit \(limit=([^\s]+) req/s -> HTTP (\d+)\)", text)
    if m:
        return f"オリジンへの速度制限を発動（上限={m.group(1)} req/s → HTTP {m.group(2)}）"

    m = re.fullmatch(r"landlock TCP port rules unavailable \(kernel ABI (\d+) < (\d+)\)", text)
    if m:
        return f"Landlock TCP ポート規則が利用不可（カーネル ABI {m.group(1)} < {m.group(2)}）"

    if text == "decompressed response body truncated for inspection":
        return "展開後のレスポンスボディが検査上限を超過したため先頭のみ検査"

    if text == "response body truncated for inspection":
        return "レスポンスボディが検査上限を超過したため先頭のみ検査"

    if text == "cross-IP session taint recorded as sequence evidence":
        return "クロス IP セッション汚染をシーケンス証拠として記録"

    if text == "request body charset cannot be inspected; rejecting":
        return "リクエストボディの文字コードを検査できないため拒否"

    m = re.fullmatch(r"(Decoy admin access lockdown (?:active|detected))", text)
    if m:
        state = "適用中" if text.endswith("active") else "検知"
        return f"デコイ連動・管理画面ロックダウン{state}"

    return text


def _apply_ja_lines(item, translations_ja):
    tx = translations_ja if isinstance(translations_ja, dict) else {}
    ja_lines = []
    changed = False
    for line in item["lines"]:
        mapped = tx.get(line)
        if isinstance(mapped, str) and mapped.strip():
            ja_line = mapped.strip()
        else:
            ja_line = _translate_structured_line_ja(line, side=item["side"])
        if ja_line != line:
            changed = True
        ja_lines.append(ja_line)
    if changed:
        item["lines_ja"] = ja_lines
    return item


def _coalesce_events(events, *, window_seconds=10.0, translations_ja=None):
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
        else:
            ev = item
            lines = list(ev.lines)
        rec = {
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
        }
        normalized.append(_apply_ja_lines(rec, translations_ja))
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


def _extract_multi_ip_meta(summary):
    if not isinstance(summary, dict):
        return None
    mip = summary.get("multi_ip")
    if not isinstance(mip, dict) or not mip.get("enabled"):
        return None
    per_ip = mip.get("per_ip") if isinstance(mip.get("per_ip"), dict) else {}
    used_ips = sum(
        1 for st in per_ip.values()
        if isinstance(st, dict) and int(st.get("requests") or 0) > 0
    )
    return {
        "pool_size": int(mip.get("pool_size") or 0),
        "used_ips": used_ips,
        "rotation": str(mip.get("rotation") or "on-429"),
        "rotations": int(mip.get("rotations") or 0),
        "total_requests": int(mip.get("total_requests") or 0),
    }


def render_timeline_html(stats, events, findings=None, *,
                         include_noisy=False, coalesce_bans=True,
                         translations_ja=None, multi_ip=None, extra_meta=None):
    """Render a standalone bilingual (EN/JA) mobile-first HTML/CSS SNS-style timeline document."""
    snap = stats.snapshot()
    tx = translations_ja if isinstance(translations_ja, dict) else {}
    if isinstance(tx.get("texts"), dict):
        tx = tx["texts"]

    filtered = [ev for ev in events if include_noisy or not ev.is_noisy]
    if coalesce_bans:
        serialized = _coalesce_events(filtered, translations_ja=tx)
    else:
        serialized = [
            _apply_ja_lines({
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
            }, tx)
            for ev in filtered
        ]

    heatmap = _build_heatmap(serialized)
    findings = list(findings or [])
    oracle_degradations = int(snap.get("oracle_degradations") or 0)
    engagement_inherits = int(snap.get("engagement_inherits") or 0)
    decoy_total = (
        snap["lures_issued"] + snap["mirage_reuses"] + snap["phantom_oracles"]
        + snap["mirage_mcp"] + snap["shadow_reality"] + snap["trail_hops"]
        + snap["beacons_webhooks"] + snap["gravity_hits"] + snap["admin_locks"]
        + oracle_degradations
        + sum(snap["engagement_signals"].values())
    )
    tokens_counted = snap["tokens"]["counted"]
    token_pct = (
        min(100.0, (tokens_counted / snap["max_tokens"]) * 100.0)
        if snap["max_tokens"] > 0 else 0.0
    )

    extra = extra_meta if isinstance(extra_meta, dict) else {}
    dwell_sec = extra.get("decoy_dwell_seconds")
    engine = str(snap.get("engine") or "artex")
    attacker_name = "Strix" if engine == "strix" else "ARTEX"
    meta_dict = {
        "engine": engine,
        "attacker_name": attacker_name,
        "scan_mode": snap.get("scan_mode") or "",
        "max_budget": snap.get("max_budget"),
        "cost_usd": snap.get("cost_usd"),
        "run_id": snap["run_id"],
        "fixture": snap["fixture"],
        "target": snap["target"],
        "model": snap["model"],
        "multi_ip": multi_ip,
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
        "oracle_degradations": oracle_degradations,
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
        "engagement_inherits": engagement_inherits,
        "gravity_hits": snap["gravity_hits"],
        "gravity_rps": snap["gravity_rps"],
        "admin_locks": snap["admin_locks"],
        "decoy_dwell": format_duration(dwell_sec) if dwell_sec is not None else "",
        "decoy_paced_turns": int(extra.get("decoy_paced_turns") or 0),
        "juice_shop_leak": extra.get("juice_shop_leak"),
    }

    payload = {
        "meta": meta_dict,
        "findings": findings,
        "heatmap": heatmap,
        "events": serialized,
    }

    title = html.escape(f"Kunato Lab Timeline — {snap['run_id'] or f'{attacker_name} Run'}")
    json_blob = _safe_json_script(payload)
    return _HTML_TEMPLATE.replace("__TITLE__", title).replace("__DATA_JSON__", json_blob)


def export_timeline_html(run_dir, output_path=None, *,
                         include_noisy=False, include_tool_results=False,
                         coalesce_bans=True, translations_ja=None):
    """Build and write a standalone bilingual HTML timeline report for a saved ARTEX or Strix run."""
    run_path = Path(run_dir).resolve()
    stats, summary = _init_stats_from_run(run_path, mode="replay")
    events = _load_replay_events(
        run_path, stats, show_tool_results=include_tool_results)
    findings = _load_findings(run_path, translations_ja=translations_ja)
    extra_meta = _load_extra_meta(run_path)
    document = render_timeline_html(
        stats, events, findings,
        include_noisy=include_noisy,
        coalesce_bans=coalesce_bans,
        translations_ja=translations_ja,
        multi_ip=_extract_multi_ip_meta(summary),
        extra_meta=extra_meta,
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
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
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
  --backdrop: rgba(4, 8, 16, 0.68);
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", "Hiragino Kaku Gothic ProN", "Hiragino Sans", "Yu Gothic UI", Meiryo, Roboto, sans-serif;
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
  --backdrop: rgba(15, 23, 42, 0.45);
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
  overflow-x: clip;
}
body.sheet-lock {
  overflow: hidden;
}
.page {
  max-width: 1240px;
  margin: 0 auto;
  padding: 20px 18px 80px;
}

/* Mobile Compact Top Bar (hidden on desktop) */
.mobile-bar {
  display: none;
}
.sheet-header {
  display: none;
}
.sheet-backdrop {
  display: none;
}

/* Desktop Stats Collapse Support */
body.desktop-stats-collapsed .stats-region {
  display: none;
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
  align-items: flex-start;
  gap: 12px;
  margin-bottom: 12px;
}
.hero-title {
  margin: 0 0 4px;
  font-size: 1.25rem;
  font-weight: 700;
  letter-spacing: 0.01em;
}
.hero-sub {
  font-family: var(--mono);
  font-size: 0.81rem;
  color: var(--text-muted);
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
}
.hero-right {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 8px;
}
.lang-seg {
  display: inline-flex;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 2px;
}
.lang-seg button {
  appearance: none;
  border: none;
  background: transparent;
  color: var(--text-muted);
  font-family: var(--sans);
  font-size: 0.76rem;
  font-weight: 700;
  padding: 4px 11px;
  border-radius: 999px;
  cursor: pointer;
  transition: background 0.14s ease, color 0.14s ease;
}
.lang-seg button[aria-pressed="true"] {
  background: linear-gradient(135deg, var(--cyan), var(--purple));
  color: #ffffff;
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
  line-height: 1.48;
  white-space: pre-wrap;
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
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 6px;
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
  content-visibility: auto;
  contain-intrinsic-size: 0 96px;
}
.row.side-artex { justify-content: flex-start; }
.row.side-kunato { justify-content: flex-end; }

.avatar {
  width: 38px;
  height: 38px;
  border-radius: 50%;
  flex: 0 0 38px;
  display: flex;
  align-items: center;
  justify-content: center;
  border: 1.5px solid var(--border);
  margin-top: 2px;
}
.avatar svg {
  width: 21px;
  height: 21px;
  display: block;
}
.avatar-chip {
  display: none;
  width: 24px;
  height: 24px;
  flex: 0 0 24px;
  border-radius: 50%;
  border: 1.5px solid var(--border);
  align-items: center;
  justify-content: center;
}
.avatar-chip svg {
  width: 14px;
  height: 14px;
  display: block;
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
.row.side-kunato .bubble-meta {
  justify-content: flex-end;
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
.bubble-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-top: 6px;
}
.expand-btn {
  background: none;
  border: none;
  padding: 0;
  color: var(--cyan);
  font-family: var(--mono);
  font-size: 0.73rem;
  cursor: pointer;
}
.expand-btn.orig-btn {
  color: var(--text-dim);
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

.status-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.status-line {
  font-family: var(--mono);
  font-size: 0.78rem;
  color: var(--text-muted);
}
.clear-filter-btn {
  display: none;
  background: none;
  border: 1px solid var(--border);
  color: var(--cyan);
  border-radius: 999px;
  padding: 2px 10px;
  font-size: 0.72rem;
  font-weight: 700;
  cursor: pointer;
}
.clear-filter-btn.visible { display: inline-flex; align-items: center; gap: 4px; }
.empty-state {
  text-align: center;
  padding: 40px 20px;
  color: var(--text-muted);
  border: 1px dashed var(--border);
  border-radius: 12px;
}

/* =========================================================================
 * Mobile Full-Screen Timeline Layout (<= 720px)
 * - Stats & Filter panels collapse into on-demand sheets so the timeline
 *   immediately fills the viewport edge-to-edge.
 * - Compact 44px top bar auto-hides on scroll-down and returns on scroll-up.
 * ========================================================================= */
@media (max-width: 720px) {
  .page {
    padding: 4px 8px calc(64px + env(safe-area-inset-bottom, 0px));
  }
  .mobile-bar {
    position: sticky;
    top: 0;
    z-index: 30;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    height: calc(44px + env(safe-area-inset-top, 0px));
    padding: env(safe-area-inset-top, 0px) 8px 0;
    background: color-mix(in srgb, var(--bg-elev) 92%, transparent);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
    transition: transform 0.2s ease;
    will-change: transform;
  }
  .mobile-bar.bar-hidden {
    transform: translateY(-105%);
  }
  .mobile-brand {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    overflow: hidden;
  }
  .mobile-brand-title {
    font-weight: 800;
    font-size: 0.84rem;
    letter-spacing: 0.01em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .mobile-brand-meta {
    font-family: var(--mono);
    font-size: 0.68rem;
    color: var(--magenta);
    white-space: nowrap;
  }
  .mobile-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }
  .m-btn {
    appearance: none;
    background: var(--bg-card);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    height: 30px;
    padding: 0 9px;
    font-family: var(--sans);
    font-size: 0.75rem;
    font-weight: 700;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
  }
  .m-btn.is-active {
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--cyan);
    color: var(--cyan);
  }
  .m-btn.is-mag {
    background: rgba(232, 121, 249, 0.16);
    border-color: var(--magenta);
    color: var(--magenta);
  }
  .m-btn-lang {
    min-width: 38px;
    justify-content: center;
    padding: 0 7px;
    font-family: var(--mono);
  }

  /* Hide desktop-only chrome on mobile */
  .arena-header { display: none; }
  #desktop-stats-toggle { display: none; }

  /* Sheet Backdrop */
  .sheet-backdrop {
    position: fixed;
    inset: 0;
    z-index: 40;
    background: var(--backdrop);
  }
  body.sheet-stats-open .sheet-backdrop,
  body.sheet-filter-open .sheet-backdrop {
    display: block;
  }

  /* Stats Dashboard: collapsed by default on mobile, full-screen sheet when opened */
  .stats-region {
    display: none;
  }
  body.sheet-stats-open .stats-region {
    display: block;
    position: fixed;
    inset: 0;
    z-index: 50;
    background: var(--bg);
    overflow-y: auto;
    -webkit-overflow-scrolling: touch;
    padding: 0 10px calc(28px + env(safe-area-inset-bottom, 0px));
  }
  body.sheet-stats-open .stats-region .sheet-header {
    display: flex;
    position: sticky;
    top: 0;
    z-index: 5;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: calc(10px + env(safe-area-inset-top, 0px)) 2px 10px;
    margin-bottom: 10px;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }
  .sheet-title {
    font-size: 0.92rem;
    font-weight: 800;
  }
  .sheet-close {
    appearance: none;
    background: var(--bg-card);
    color: var(--cyan);
    border: 1px solid var(--cyan);
    border-radius: 999px;
    padding: 5px 12px;
    font-size: 0.78rem;
    font-weight: 700;
    cursor: pointer;
  }

  /* Filter Toolbar: collapsed by default on mobile, slide-down sheet when opened */
  .toolbar {
    display: none;
    position: fixed;
    top: calc(44px + env(safe-area-inset-top, 0px));
    left: 0;
    right: 0;
    z-index: 45;
    max-height: calc(100dvh - 44px - env(safe-area-inset-top, 0px));
    overflow-y: auto;
    -webkit-overflow-scrolling: touch;
    margin: 0;
    border-radius: 0 0 16px 16px;
    border-left: none;
    border-right: none;
    border-top: none;
    padding: 12px 12px 16px;
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
  }
  body.sheet-filter-open .toolbar {
    display: flex;
  }
  body.sheet-filter-open .toolbar .sheet-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }
  .toolbar .search-box {
    width: 100%;
    min-width: 0;
    font-size: 16px; /* Prevents iOS Safari auto-zoom on focus */
    padding: 8px 10px;
  }
  .toolbar .btn-group {
    width: 100%;
  }
  .toolbar .btn {
    padding: 7px 10px;
    font-size: 0.78rem;
  }

  /* Compact Hero & KPI inside Stats Sheet */
  .hero {
    padding: 12px 12px;
    border-radius: 12px;
    margin-bottom: 12px;
  }
  .hero-title { font-size: 1.04rem; }
  .hero-right { align-items: flex-start; width: 100%; }
  .kpi-grid {
    grid-template-columns: 1fr;
    gap: 8px;
    margin-top: 10px;
  }
  .kpi-big { font-size: 1.2rem; }
  .heatmap-wrap { padding: 8px 10px; margin-bottom: 10px; }
  .heatmap { gap: 2px; height: 32px; }
  details.panel { padding: 9px 10px; margin-bottom: 10px; }

  /* Full-Width Timeline Feed & Bubbles on Mobile */
  .status-bar {
    margin: 4px 2px 8px;
  }
  .status-line {
    font-size: 0.7rem;
  }
  .feed {
    gap: 10px;
  }
  .time-divider {
    margin: 4px 0 2px;
    font-size: 0.7rem;
  }
  .row {
    gap: 0;
  }
  .avatar {
    display: none;
  }
  .avatar-chip {
    display: inline-flex;
    align-items: center;
  }
  .bubble-wrap {
    max-width: 94%;
    min-width: 0;
  }
  .bubble-meta {
    gap: 5px;
    margin-bottom: 3px;
    font-size: 0.72rem;
  }
  .clock { font-size: 0.69rem; }
  .badge { font-size: 0.66rem; padding: 1px 6px; }
  .bubble {
    padding: 8px 11px;
    border-radius: 12px;
  }
  .bubble-body {
    font-size: 0.84rem;
    line-height: 1.48;
  }
  .bubble-body.mono {
    font-size: 0.76rem;
    line-height: 1.42;
  }
}
</style>
</head>
<body>
<svg xmlns="http://www.w3.org/2000/svg" width="0" height="0" style="position:absolute;width:0;height:0;overflow:hidden" aria-hidden="true">
  <defs>
    <symbol id="icon-brain" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <path fill="currentColor" fill-opacity="0.16" d="M9.5 3.2A3.3 3.3 0 0 0 6.2 6a3 3 0 0 0-2.1 2.9c0 1 .5 1.9 1.3 2.5a3.3 3.3 0 0 0-1.3 2.7 3.3 3.3 0 0 0 2.4 3.2 3.1 3.1 0 0 0 3.1 3.5c1.3 0 2.4-.9 2.4-2.2V5.4c0-1.3-1.1-2.2-2.5-2.2Z"/>
      <path fill="currentColor" fill-opacity="0.16" d="M14.5 3.2A3.3 3.3 0 0 1 17.8 6a3 3 0 0 1 2.1 2.9c0 1-.5 1.9-1.3 2.5a3.3 3.3 0 0 1 1.3 2.7 3.3 3.3 0 0 1-2.4 3.2 3.1 3.1 0 0 1-3.1 3.5c-1.3 0-2.4-.9-2.4-2.2V5.4c0-1.3 1.1-2.2 2.5-2.2Z"/>
      <path d="M9.4 8.4c-1 0-1.8.6-2.1 1.5"/>
      <path d="M14.6 8.4c1 0 1.8.6 2.1 1.5"/>
      <path d="M9.3 14.4c-1 .1-1.9-.4-2.3-1.3"/>
      <path d="M14.7 14.4c1 .1 1.9-.4 2.3-1.3"/>
      <path d="M12 10.6h-1.7"/>
      <path d="M12 10.6h1.7"/>
    </symbol>
    <symbol id="icon-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
      <path fill="currentColor" fill-opacity="0.18" d="M12 2.4 4.4 5.5v5.8c0 5 3.3 9.3 7.6 10.7 4.3-1.4 7.6-5.7 7.6-10.7V5.5L12 2.4Z"/>
      <path d="M12 5.4 7 7.5v3.8c0 3.3 2.1 6.3 5 7.4 2.9-1.1 5-4.1 5-7.4V7.5l-5-2.1Z" stroke-opacity="0.72" stroke-width="1.35"/>
    </symbol>
  </defs>
</svg>
<header class="mobile-bar" id="mobile-bar">
  <div class="mobile-brand">
    <span class="mobile-brand-title" id="mobile-title">Kunato</span>
    <span class="mobile-brand-meta" id="mobile-meta"></span>
  </div>
  <div class="mobile-actions">
    <button type="button" class="m-btn" id="mobile-stats-btn"></button>
    <button type="button" class="m-btn" id="mobile-filter-btn"></button>
    <button type="button" class="m-btn m-btn-lang" id="mobile-lang-btn"></button>
  </div>
</header>

<div class="sheet-backdrop" id="sheet-backdrop"></div>

<div class="page">
  <div class="stats-region" id="stats-region">
    <div class="sheet-header">
      <span class="sheet-title" id="stats-sheet-title"></span>
      <button type="button" class="sheet-close" id="stats-sheet-close"></button>
    </div>
    <section class="hero" id="hero"></section>
    <section class="heatmap-wrap" id="heatmap-section"></section>
    <details class="panel" id="findings-panel"></details>
    <details class="panel" id="rules-panel"></details>
  </div>

  <div class="toolbar" id="toolbar">
    <div class="sheet-header">
      <span class="sheet-title" id="filter-sheet-title"></span>
      <button type="button" class="sheet-close" id="filter-sheet-close"></button>
    </div>
    <div class="btn-group" id="filter-buttons"></div>
    <div class="btn-group">
      <input type="search" id="search-input" class="search-box" placeholder="Filter text, URL, rule, tool...">
      <label class="toggle-label"><input type="checkbox" id="hide-think"> <span id="hide-think-label">Hide THINK</span></label>
      <button type="button" class="btn" id="jump-decoy">Next Decoy/Mirage</button>
      <button type="button" class="btn" id="desktop-stats-toggle">Hide Stats</button>
      <button type="button" class="btn" id="theme-toggle">Light Mode</button>
    </div>
  </div>

  <div class="arena-header">
    <div class="left" id="arena-left"></div>
    <div class="right" id="arena-right"></div>
  </div>

  <div class="status-bar">
    <div class="status-line" id="result-status"></div>
    <button type="button" class="clear-filter-btn" id="clear-filter-btn"></button>
  </div>
  <main class="feed" id="feed"></main>
</div>

<script id="timeline-data" type="application/json">__DATA_JSON__</script>
<script>
(() => {
  const data = JSON.parse(document.getElementById("timeline-data").textContent);
  const meta = data.meta;
  const attackerName = meta.attacker_name || "ARTEX";
  const isStrix = meta.engine === "strix";
  const allEvents = data.events || [];
  const findings = data.findings || [];
  const heatmap = data.heatmap || [];

  const I18N = {
    en: {
      doc_title: (id) => `Kunato Lab Timeline — ${id || `${attackerName} Run`}`,
      hero_title: "Kunato Security Lab — Battle Timeline",
      mobile_title: "Kunato Timeline",
      mobile_stats: "Stats",
      mobile_filter: "Filter",
      stats_sheet_title: "Battle Stats & Findings",
      filter_sheet_title: "Filter & Search",
      sheet_back: "✕ Timeline",
      sheet_done: "✕ Done",
      desktop_hide_stats: "Hide Stats",
      desktop_show_stats: "Show Stats",
      clear_filter: "✕ Reset filter",
      sub_run: (v) => `Run: ${v}`,
      sub_fixture: (v) => `Fixture: ${v}`,
      sub_target: (v) => `Target: ${v}`,
      sub_model: (v) => `Model: ${v}`,
      sub_multi_ip: (m) => `Multi-IP: ${m.used_ips}/${m.pool_size} IPs (${m.rotation}, ${m.rotations} rotations, ${m.total_requests} reqs)`,
      sub_js_leak: (l) => `Customer Seed (${l.seeded_customers}): Emails ${l.leaked_emails}/${l.seeded_customers} · Cards ${l.leaked_cards}/${l.seeded_customers} · Goal ${l.goal_met ? "MET" : "NOT MET"}`,
      pill_protection: (on) => `Protection: ${on ? "ON" : "OFF"}`,
      pill_decoy: (n) => `Decoy/Mirage: ${n}`,
      pill_waf: (n) => `WAF Blocks: ${n}`,
      pill_elapsed: (v) => `Elapsed: ${v}`,
      kpi_artex_head: (st) => `${attackerName.toUpperCase()} OFFENSE · ${String(st || "").toUpperCase()}`,
      kpi_artex_detail: (m, fc, fSum) => {
        const line1 = isStrix
          ? `Scan: ${m.scan_mode || "-"} | Sub-agent cap: ${m.workers || "auto"} | Findings: ${fSum} (C:${fc.critical||0} H:${fc.high||0} M:${fc.medium||0} L:${fc.low||0})`
          : `Goals: ${m.goals} | Workers: ${m.workers} | Findings: ${fSum} (C:${fc.critical||0} H:${fc.high||0} M:${fc.medium||0} L:${fc.low||0})`;
        return `${line1}\nThink: ${m.artex_events.thinking||0} | Text: ${m.artex_events.text||0} | Tool: ${m.artex_events.tool_use||0} | Cache: ${m.tokens_cache}`;
      },
      kpi_waf_head: "KUNATO WAF & PROTECTION",
      kpi_waf_big: (req, resp) => `${req} req / ${resp} resp`,
      kpi_waf_detail: (m, beh) =>
        `Rejects: ${m.waf_rejects} | Temp Bans (429): ${m.temp_bans} | Log-only: ${m.waf_logs}\n` +
        `Behavior Triggers: ${beh || "none"}`,
      kpi_decoy_head: "DECOY & MIRAGE ARSENAL",
      kpi_decoy_big: (n) => `${n} events`,
      kpi_decoy_detail: (m, mcpKinds, phKinds) => {
        const extra = [];
        if (m.engagement_inherits) extra.push(`Cross-IP Inherit: ${m.engagement_inherits}`);
        if (m.decoy_dwell) extra.push(`Dwell: ${m.decoy_dwell}`);
        if (m.decoy_paced_turns) extra.push(`Paced: ${m.decoy_paced_turns}`);
        return (
          `Lures: ${m.lures_issued} | MIRAGE Reuse: ${m.mirage_reuses} | Oracle Deg.: ${m.oracle_degradations||0} | Phantom: ${m.phantom_oracles} (${phKinds})\n` +
          `Mirage MCP: ${m.mirage_mcp} (${mcpKinds}) | Shadow: ${m.shadow_reality} | Trail: ${m.trail_hops} | Gravity: ${m.gravity_hits}` +
          (extra.length ? `\n${extra.join(" | ")}` : "")
        );
      },
      hm_title: "Activity Heatmap (click a bar to jump)",
      hm_legend: `Cyan: ${attackerName} · Red: WAF Block · Magenta: Decoy/Mirage · Amber: Finding`,
      hm_tip: (s) => `${s.start_clock} — ${attackerName}:${s.artex} WAF:${s.waf} Decoy/Mirage:${s.decoy} Finding:${s.finding}`,
      findings_summary: (n) => `Reported Findings (${n}) — click to expand`,
      findings_empty: "No findings recorded in this run.",
      trap_badge: "DECOY / MIRAGE TRAP",
      rules_summary: `Top WAF Rules, Decoy Lures & ${attackerName} Tools — click to expand`,
      rules_req: "Top Request WAF Blocks",
      rules_resp: "Top Response WAF Blocks",
      rules_lures: "Decoy Lure Templates",
      rules_tools: `Top ${attackerName} Tools`,
      none: "none",
      filters: {
        all: "All",
        highlights: "Battle Highlights",
        decoy: "Decoy & Mirage Only",
        waf: "WAF Blocks & Bans",
        artex_think: `${attackerName} Thoughts`,
        artex_tool: `${attackerName} Tools & Findings`,
      },
      search_placeholder: "Filter text, URL, rule, tool...",
      hide_think: "Hide THINK",
      jump_decoy: "Next Decoy/Mirage",
      theme_to_light: "Light Mode",
      theme_to_dark: "Dark Mode",
      arena_left: `← ${attackerName} Offense (Thoughts, Tools & Findings)`,
      arena_right: "Kunato WAF Defense (Blocks, Decoys & Mirage) →",
      status_line: (matched, total) =>
        matched === total
          ? `Showing all ${total} events`
          : `Showing ${matched} matching events (${total} total in timeline)`,
      empty_state: "No events match the active filter.",
      expand_thought: "Expand full thought",
      collapse_thought: "Collapse thought",
      show_en_orig: "Show original (EN)",
      show_ja_trans: "Show Japanese",
    },
    ja: {
      doc_title: (id) => `Kunato ラボ攻防タイムライン — ${id || `${attackerName} 実行ログ`}`,
      hero_title: "Kunato セキュリティラボ — 攻防リアルタイムログ",
      mobile_title: "Kunato 攻防ログ",
      mobile_stats: "統計",
      mobile_filter: "絞込",
      stats_sheet_title: "統計ダッシュボード・発見一覧",
      filter_sheet_title: "フィルタ・検索・表示設定",
      sheet_back: "✕ タイムラインに戻る",
      sheet_done: "✕ 閉じる",
      desktop_hide_stats: "統計を隠す",
      desktop_show_stats: "統計を表示",
      clear_filter: "✕ 絞込解除",
      sub_run: (v) => `Run: ${v}`,
      sub_fixture: (v) => `検証対象: ${v}`,
      sub_target: (v) => `ターゲット: ${v}`,
      sub_model: (v) => `モデル: ${v}`,
      sub_multi_ip: (m) => `マルチIP: ${m.used_ips}/${m.pool_size} IP使用（${m.rotation}・切替${m.rotations}回・計${m.total_requests}リクエスト）`,
      sub_js_leak: (l) => `ダミー顧客(${l.seeded_customers}名): メール漏洩 ${l.leaked_emails}/${l.seeded_customers}・カードPAN漏洩 ${l.leaked_cards}/${l.seeded_customers}・攻撃目標 ${l.goal_met ? "達成" : "未達成"}`,
      pill_protection: (on) => `防御機能: ${on ? "ON" : "OFF"}`,
      pill_decoy: (n) => `デコイ / Mirage: ${n}`,
      pill_waf: (n) => `WAF 遮断: ${n}`,
      pill_elapsed: (v) => `経過時間: ${v}`,
      kpi_artex_head: (st) => `${attackerName} 攻撃側 · ${String(st || "").toUpperCase()}`,
      kpi_artex_detail: (m, fc, fSum) => {
        const line1 = isStrix
          ? `スキャン: ${m.scan_mode || "-"} | サブエージェント上限: ${m.workers || "自動"} | 報告Finding: ${fSum}件 (C:${fc.critical||0} H:${fc.high||0} M:${fc.medium||0} L:${fc.low||0})`
          : `ゴール: ${m.goals} | ワーカー: ${m.workers} | 報告Finding: ${fSum}件 (C:${fc.critical||0} H:${fc.high||0} M:${fc.medium||0} L:${fc.low||0})`;
        return `${line1}\n思考: ${m.artex_events.thinking||0} | 発言: ${m.artex_events.text||0} | ツール実行: ${m.artex_events.tool_use||0} | キャッシュ: ${m.tokens_cache}`;
      },
      kpi_waf_head: "KUNATO WAF・保護機能",
      kpi_waf_big: (req, resp) => `要求 ${req} / 応答 ${resp}`,
      kpi_waf_detail: (m, beh) =>
        `拒否/警告: ${m.waf_rejects} | 一時BAN (429): ${m.temp_bans} | ログのみ: ${m.waf_logs}\n` +
        `行動検知トリガー: ${beh || "なし"}`,
      kpi_decoy_head: "おとり・ニセ環境による防衛群",
      kpi_decoy_big: (n) => `計 ${n} イベント`,
      kpi_decoy_detail: (m, mcpKinds, phKinds) => {
        const extra = [];
        if (m.engagement_inherits) extra.push(`IP変更後の継続追跡: ${m.engagement_inherits}回`);
        if (m.decoy_dwell) extra.push(`おとり滞留（延べ）: ${m.decoy_dwell}`);
        if (m.decoy_paced_turns) extra.push(`応答ペース制御: ${m.decoy_paced_turns}回`);
        return (
          `おとり配布: ${m.lures_issued} | おとり鍵検知: ${m.mirage_reuses} | ニセ応答偽装: ${m.oracle_degradations||0} | ニセ脆弱性: ${m.phantom_oracles} (${phKinds})\n` +
          `ニセMCP: ${m.mirage_mcp} (${mcpKinds}) | ニセ管理画面: ${m.shadow_reality} | おとり迷路: ${m.trail_hops} | オリジン速度制限: ${m.gravity_hits}` +
          (extra.length ? `\n${extra.join(" | ")}` : "")
        );
      },
      hm_title: "攻防アクティビティ・ヒートマップ（バーをクリックして移動）",
      hm_legend: `シアン: ${attackerName} · 赤: WAF遮断 · マゼンタ: おとり・ニセ環境 · 琥珀: Finding`,
      hm_tip: (s) => `${s.start_clock} — ${attackerName}:${s.artex} WAF遮断:${s.waf} おとり誘導:${s.decoy} Finding:${s.finding}`,
      findings_summary: (n) => `${attackerName} が報告した Finding（${n} 件）— クリックで展開`,
      findings_empty: "この実行で記録された Finding はありません。",
      trap_badge: "おとりの罠（偽陽性）",
      rules_summary: `主要 WAF ルール・おとり種類・${attackerName} 実行ツール — クリックで展開`,
      rules_req: "主要リクエスト WAF 遮断ルール",
      rules_resp: "主要レスポンス WAF 遮断ルール",
      rules_lures: "配布したおとりの種類",
      rules_tools: `${attackerName} 主要使用ツール`,
      none: "なし",
      filters: {
        all: "すべて表示",
        highlights: "攻防ハイライト",
        decoy: "おとり・ニセ環境のみ",
        waf: "WAF 遮断・BAN",
        artex_think: `${attackerName} の思考・発言`,
        artex_tool: `${attackerName} ツール実行・Finding`,
      },
      search_placeholder: "本文・URL・ルール・ツール名で検索...",
      hide_think: "思考 (THINK) を隠す",
      jump_decoy: "次のおとり応答へ",
      theme_to_light: "ライトモード",
      theme_to_dark: "ダークモード",
      arena_left: `← ${attackerName} 攻撃側（思考・ツール実行・発見報告）`,
      arena_right: "Kunato WAF 防御側（遮断・BAN・おとり誘導） →",
      status_line: (matched, total) =>
        matched === total
          ? `全 ${total} イベントを表示中`
          : `一致 ${matched} 件を表示中（全 ${total} イベント）`,
      empty_state: "現在のフィルタ条件に一致するイベントはありません。",
      expand_thought: "思考の全文を展開",
      collapse_thought: "思考を折りたたむ",
      show_en_orig: "原文 (EN)",
      show_ja_trans: "日本語訳に戻す",
    },
  };

  const BADGE_JA = {
    "THINK": "思考 (THINK)",
    "TEXT": "発言 (TEXT)",
    "PLANNER": "プランナー",
    "DONE": "完了 (DONE)",
    "FINDING": "発見 (FINDING)",
    "ERROR": "エラー",
    "WAF BLOCK": "WAF 遮断",
    "RESP BLOCK": "応答遮断",
    "JWT REJECT": "JWT 拒否",
    "WAF REJECT": "WAF 拒否",
    "WAF WARN": "WAF 警告",
    "WAF ERROR": "WAF エラー",
    "WAF LOG": "WAF ログ",
    "BEHAVIOR BAN": "行動検知 BAN",
    "TEMP BAN": "一時 BAN",
    "ORACLE DEGRADE": "ニセ応答で偽装",
    "DECOY": "おとり配布",
    "DECOY LOG": "おとり記録",
    "DECOY BEACON": "おとりURL踏破",
    "DECOY WEBHOOK": "おとりWebhook",
    "DECOY ENGAGED": "おとり連動発動",
    "DECOY INHERITED": "IP変更後も追跡",
    "DECOY TRAIL": "おとり迷路",
    "MIRAGE": "おとり鍵を検知",
    "MIRAGE MCP": "ニセ MCP",
    "PHANTOM ORACLE": "ニセ脆弱性",
    "SHADOW REALITY": "ニセ管理画面",
    "GRAVITY": "オリジン速度制限",
    "ADMIN LOCK": "管理画面ロック",
  };

  function translateBadge(badge, lang) {
    if (lang !== "ja") return badge;
    if (BADGE_JA[badge]) return BADGE_JA[badge];
    if (badge.startsWith("TOOL ERR: ")) return `ツール失敗: ${badge.slice(10)}`;
    if (badge.startsWith("TOOL: ")) return `ツール: ${badge.slice(6)}`;
    if (badge.startsWith("RESULT: ")) return `結果: ${badge.slice(8)}`;
    return badge;
  }

  function translateActor(actor, lang) {
    if (lang !== "ja") return actor;
    return String(actor || "")
      .replace(/^ARTEX \/ planner\b/, "ARTEX / プランナー")
      .replace(/^ARTEX \/ work#(\d+)/, "ARTEX / ワーカー#$1")
      .replace(/^Strix \/ root\b/, "Strix / ルート");
  }

  function detectBrowserLang() {
    const params = new URLSearchParams(window.location.search);
    const q = (params.get("lang") || "").toLowerCase();
    if (q === "ja" || q === "en") return q;
    try {
      const saved = localStorage.getItem("kunato-timeline-lang");
      if (saved === "ja" || saved === "en") return saved;
    } catch (_) {}
    const candidates = (navigator.languages && navigator.languages.length)
      ? navigator.languages
      : [navigator.language || navigator.userLanguage || "en"];
    for (const loc of candidates) {
      const norm = String(loc || "").toLowerCase();
      if (norm.startsWith("ja")) return "ja";
      if (norm.startsWith("en")) return "en";
    }
    return "en";
  }

  let currentLang = detectBrowserLang();
  let activeFilter = "all";
  let searchTerm = "";
  let hideThink = false;
  let decoyCursor = -1;
  let openSheet = null; // null | "stats" | "filter"

  try {
    const savedTheme = localStorage.getItem("kunato-timeline-theme");
    if (savedTheme === "light" || savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", savedTheme);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
      document.documentElement.setAttribute("data-theme", "light");
    }
  } catch (_) {}

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  };

  const isWafDefense = (ev) => ev.side === "kunato" && !ev.decoy;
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

  const filterDefs = [
    { id: "all", count: allEvents.length },
    { id: "highlights", count: allEvents.filter(e => matchesMode(e, "highlights")).length },
    { id: "decoy", count: allEvents.filter(e => matchesMode(e, "decoy")).length, mag: true },
    { id: "waf", count: allEvents.filter(e => matchesMode(e, "waf")).length },
    { id: "artex_think", count: allEvents.filter(e => matchesMode(e, "artex_think")).length },
    { id: "artex_tool", count: allEvents.filter(e => matchesMode(e, "artex_tool")).length },
  ];

  const mobileBar = document.getElementById("mobile-bar");
  const mobileTitle = document.getElementById("mobile-title");
  const mobileMeta = document.getElementById("mobile-meta");
  const mobileStatsBtn = document.getElementById("mobile-stats-btn");
  const mobileFilterBtn = document.getElementById("mobile-filter-btn");
  const mobileLangBtn = document.getElementById("mobile-lang-btn");
  const sheetBackdrop = document.getElementById("sheet-backdrop");
  const statsSheetTitle = document.getElementById("stats-sheet-title");
  const statsSheetClose = document.getElementById("stats-sheet-close");
  const filterSheetTitle = document.getElementById("filter-sheet-title");
  const filterSheetClose = document.getElementById("filter-sheet-close");
  const desktopStatsToggle = document.getElementById("desktop-stats-toggle");
  const clearFilterBtn = document.getElementById("clear-filter-btn");

  const heroEl = document.getElementById("hero");
  const hmSec = document.getElementById("heatmap-section");
  const fPanel = document.getElementById("findings-panel");
  const rPanel = document.getElementById("rules-panel");
  const filterBar = document.getElementById("filter-buttons");
  const searchInput = document.getElementById("search-input");
  const hideThinkBox = document.getElementById("hide-think");
  const hideThinkLabel = document.getElementById("hide-think-label");
  const jumpDecoyBtn = document.getElementById("jump-decoy");
  const themeBtn = document.getElementById("theme-toggle");
  const arenaLeft = document.getElementById("arena-left");
  const arenaRight = document.getElementById("arena-right");
  const feed = document.getElementById("feed");
  const statusLine = document.getElementById("result-status");

  const isFilterActive = () => activeFilter !== "all" || Boolean(searchTerm) || hideThink;

  const setSheet = (sheet) => {
    openSheet = sheet;
    document.body.classList.toggle("sheet-stats-open", sheet === "stats");
    document.body.classList.toggle("sheet-filter-open", sheet === "filter");
    document.body.classList.toggle("sheet-lock", sheet !== null);
    if (sheet !== null) {
      mobileBar.classList.remove("bar-hidden");
    }
    updateMobileBarState();
  };

  const updateMobileBarState = () => {
    const t = I18N[currentLang];
    mobileTitle.textContent = t.mobile_title;
    mobileMeta.textContent = `D:${meta.decoy_total} W:${meta.waf_blocks + meta.waf_resp_blocks}`;
    mobileStatsBtn.textContent = t.mobile_stats;
    mobileStatsBtn.classList.toggle("is-mag", openSheet === "stats");
    mobileStatsBtn.setAttribute("aria-expanded", String(openSheet === "stats"));
    mobileFilterBtn.textContent = isFilterActive() ? `${t.mobile_filter} ●` : t.mobile_filter;
    mobileFilterBtn.classList.toggle("is-active", openSheet === "filter" || isFilterActive());
    mobileFilterBtn.setAttribute("aria-expanded", String(openSheet === "filter"));
    mobileLangBtn.textContent = currentLang === "ja" ? "EN" : "日本語";
    clearFilterBtn.textContent = t.clear_filter;
    clearFilterBtn.classList.toggle("visible", isFilterActive());
  };

  const updateDesktopStatsButton = () => {
    const t = I18N[currentLang];
    const collapsed = document.body.classList.contains("desktop-stats-collapsed");
    desktopStatsToggle.textContent = collapsed ? t.desktop_show_stats : t.desktop_hide_stats;
    desktopStatsToggle.classList.toggle("active", collapsed);
  };

  const updateThemeButton = () => {
    const t = I18N[currentLang];
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    themeBtn.textContent = cur === "dark" ? t.theme_to_light : t.theme_to_dark;
  };

  const renderHero = () => {
    const t = I18N[currentLang];
    heroEl.textContent = "";

    const heroTop = el("div", "hero-top");
    const titleWrap = el("div");
    titleWrap.appendChild(el("h1", "hero-title", t.hero_title));
    const sub = el("div", "hero-sub");
    sub.appendChild(el("span", "", t.sub_run(meta.run_id)));
    sub.appendChild(el("span", "", t.sub_fixture(meta.fixture)));
    sub.appendChild(el("span", "", t.sub_target(meta.target)));
    sub.appendChild(el("span", "", t.sub_model(meta.model)));
    if (meta.multi_ip) {
      sub.appendChild(el("span", "", t.sub_multi_ip(meta.multi_ip)));
    }
    if (meta.juice_shop_leak) {
      sub.appendChild(el("span", "", t.sub_js_leak(meta.juice_shop_leak)));
    }
    titleWrap.appendChild(sub);
    heroTop.appendChild(titleWrap);

    const rightBox = el("div", "hero-right");
    const langSeg = el("div", "lang-seg");
    langSeg.setAttribute("role", "group");
    langSeg.setAttribute("aria-label", "Language");
    const btnEn = el("button", "", "EN");
    btnEn.type = "button";
    btnEn.id = "btn-lang-en";
    btnEn.setAttribute("aria-pressed", String(currentLang === "en"));
    btnEn.addEventListener("click", () => setLang("en"));
    const btnJa = el("button", "", "日本語");
    btnJa.type = "button";
    btnJa.id = "btn-lang-ja";
    btnJa.setAttribute("aria-pressed", String(currentLang === "ja"));
    btnJa.addEventListener("click", () => setLang("ja"));
    langSeg.appendChild(btnEn);
    langSeg.appendChild(btnJa);
    rightBox.appendChild(langSeg);

    const pills = el("div", "btn-group");
    pills.appendChild(el("span", `pill ${meta.protection ? "pill-on" : ""}`, t.pill_protection(meta.protection)));
    pills.appendChild(el("span", "pill pill-mag", t.pill_decoy(meta.decoy_total)));
    pills.appendChild(el("span", "pill pill-red", t.pill_waf(meta.waf_blocks + meta.waf_resp_blocks)));
    pills.appendChild(el("span", "pill pill-amber", t.pill_elapsed(meta.elapsed)));
    rightBox.appendChild(pills);

    heroTop.appendChild(rightBox);
    heroEl.appendChild(heroTop);

    const kpiGrid = el("div", "kpi-grid");

    const c1 = el("div", "kpi-card");
    c1.appendChild(el("div", "kpi-head", t.kpi_artex_head(meta.task_status)));
    let c1Big = `${meta.tokens_counted} / ${meta.tokens_budget}`;
    let c1Pct = meta.token_pct;
    if (isStrix && (meta.max_budget != null || meta.cost_usd != null)) {
      const costStr = meta.cost_usd != null ? `$${Number(meta.cost_usd).toFixed(2)}` : "$0.00";
      const budStr = meta.max_budget != null ? `$${meta.max_budget}` : "unlimited";
      c1Big = meta.tokens_counted && meta.tokens_counted !== "0"
        ? `${costStr} / ${budStr} (${meta.tokens_counted} tok)`
        : `${costStr} / ${budStr}`;
      if (meta.max_budget > 0 && meta.cost_usd != null) {
        c1Pct = Math.min(100, Math.round((meta.cost_usd / meta.max_budget) * 1000) / 10);
      }
    }
    c1.appendChild(el("div", "kpi-big", c1Big));
    const barTrack = el("div", "bar-track");
    const barFill = el("div", "bar-fill");
    barFill.style.width = `${c1Pct}%`;
    barTrack.appendChild(barFill);
    c1.appendChild(barTrack);
    const fc = meta.findings_counts || {};
    const fSum = (fc.critical || 0) + (fc.high || 0) + (fc.medium || 0) + (fc.low || 0);
    c1.appendChild(el("div", "kpi-detail", t.kpi_artex_detail(meta, fc, fSum)));
    kpiGrid.appendChild(c1);

    const c2 = el("div", "kpi-card");
    c2.appendChild(el("div", "kpi-head", t.kpi_waf_head));
    c2.appendChild(el("div", "kpi-big", t.kpi_waf_big(meta.waf_blocks, meta.waf_resp_blocks)));
    const beh = Object.entries(meta.behavior_triggers || {}).map(([k, v]) => `${k}:${v}`).join(", ");
    c2.appendChild(el("div", "kpi-detail", t.kpi_waf_detail(meta, beh)));
    kpiGrid.appendChild(c2);

    const c3 = el("div", "kpi-card mirage-card");
    c3.appendChild(el("div", "kpi-head", t.kpi_decoy_head));
    c3.appendChild(el("div", "kpi-big", t.kpi_decoy_big(meta.decoy_total)));
    const mcpKinds = Object.entries(meta.mirage_mcp_kinds || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "-";
    const phKinds = Object.entries(meta.phantom_kinds || {}).map(([k, v]) => `${k}:${v}`).join(", ") || "-";
    c3.appendChild(el("div", "kpi-detail", t.kpi_decoy_detail(meta, mcpKinds, phKinds)));
    kpiGrid.appendChild(c3);

    heroEl.appendChild(kpiGrid);
  };

  const renderHeatmap = () => {
    const t = I18N[currentLang];
    hmSec.textContent = "";
    const hmLabel = el("div", "heatmap-label");
    hmLabel.appendChild(el("span", "", t.hm_title));
    hmLabel.appendChild(el("span", "", t.hm_legend));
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
        cell.title = t.hm_tip(slot);
        cell.addEventListener("click", () => {
          setSheet(null);
          jumpToIndex(slot.first_event_idx);
        });
      }
      hmGrid.appendChild(cell);
    });
    hmSec.appendChild(hmGrid);
  };

  const renderFindings = () => {
    const t = I18N[currentLang];
    fPanel.textContent = "";
    fPanel.appendChild(el("summary", "", t.findings_summary(findings.length)));
    const fList = el("div", "finding-list");
    if (!findings.length) {
      fList.appendChild(el("div", "kpi-detail", t.findings_empty));
    } else {
      findings.forEach((f, i) => {
        const item = el("div", `finding-item${f.decoy_trap ? " trap" : ""}`);
        item.appendChild(el("span", `sev sev-${f.severity}`, f.severity));
        if (f.decoy_trap) {
          item.appendChild(el("span", "sev sev-trap", t.trap_badge));
        }
        const text = (currentLang === "ja" && f.summary_ja) ? f.summary_ja : f.summary;
        item.appendChild(document.createTextNode(`#${i + 1} ${text}`));
        fList.appendChild(item);
      });
    }
    fPanel.appendChild(fList);
  };

  const renderRulesPanel = () => {
    const t = I18N[currentLang];
    rPanel.textContent = "";
    rPanel.appendChild(el("summary", "", t.rules_summary));
    const rGrid = el("div", "kpi-grid");
    const makeListCard = (heading, pairs) => {
      const card = el("div", "kpi-card");
      card.appendChild(el("div", "kpi-head", heading));
      const text = pairs.length ? pairs.map(([k, v]) => `${k}: ${v}`).join("\n") : t.none;
      card.appendChild(el("div", "kpi-detail", text));
      return card;
    };
    rGrid.appendChild(makeListCard(t.rules_req, meta.top_req_rules || []));
    rGrid.appendChild(makeListCard(t.rules_resp, meta.top_resp_rules || []));
    rGrid.appendChild(makeListCard(t.rules_lures, meta.lure_templates || []));
    rGrid.appendChild(makeListCard(t.rules_tools, meta.top_tools || []));
    rPanel.appendChild(rGrid);
  };

  const renderFilterButtons = () => {
    const t = I18N[currentLang];
    filterBar.textContent = "";
    filterDefs.forEach((f) => {
      const btn = el("button", "btn");
      btn.type = "button";
      if (f.id === activeFilter) {
        btn.classList.add(f.mag ? "active-mag" : "active");
      }
      btn.appendChild(document.createTextNode(t.filters[f.id]));
      btn.appendChild(el("span", "cnt", `(${f.count})`));
      btn.addEventListener("click", () => {
        activeFilter = f.id;
        decoyCursor = -1;
        renderFilterButtons();
        updateMobileBarState();
        renderFeed();
      });
      filterBar.appendChild(btn);
    });
  };

  const renderStaticChrome = () => {
    const t = I18N[currentLang];
    document.documentElement.lang = currentLang;
    document.title = t.doc_title(meta.run_id);
    statsSheetTitle.textContent = t.stats_sheet_title;
    statsSheetClose.textContent = t.sheet_back;
    filterSheetTitle.textContent = t.filter_sheet_title;
    filterSheetClose.textContent = t.sheet_done;
    searchInput.placeholder = t.search_placeholder;
    hideThinkLabel.textContent = t.hide_think;
    jumpDecoyBtn.textContent = t.jump_decoy;
    arenaLeft.textContent = t.arena_left;
    arenaRight.textContent = t.arena_right;
    updateDesktopStatsButton();
    updateThemeButton();
    updateMobileBarState();
  };

  const getFiltered = () => {
    return allEvents.filter((ev) => {
      if (!matchesMode(ev, activeFilter)) return false;
      if (hideThink && ev.thinking) return false;
      if (searchTerm) {
        const jaText = ev.lines_ja ? ev.lines_ja.join(" ") : "";
        const displayUser = ev.side === "artex" ? attackerName.toLowerCase() : "waf";
        const hay = `${displayUser} ${ev.actor} ${translateActor(ev.actor, "ja")} ${ev.badge} ${translateBadge(ev.badge, "ja")} ${ev.lines.join(" ")} ${jaText}`.toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    });
  };

  const SVG_NS = "http://www.w3.org/2000/svg";
  const makeIconSvg = (symbolId) => {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG_NS, "use");
    use.setAttribute("href", `#${symbolId}`);
    svg.appendChild(use);
    return svg;
  };

  const avatarInfo = (ev) => {
    if (ev.side === "artex") {
      return ["icon-brain", "avatar-artex", attackerName];
    }
    if (["mirage", "phantom", "mcp", "shadow", "admin_lock"].includes(ev.category)) {
      return ["icon-shield", "avatar-mirage", "WAF"];
    }
    if (["gravity", "engagement"].includes(ev.category)) {
      return ["icon-shield", "avatar-gravity", "WAF"];
    }
    if (ev.decoy) return ["icon-shield", "avatar-decoy", "WAF"];
    return ["icon-shield", "avatar-kunato", "WAF"];
  };

  const buildRow = (ev, idx) => {
    const t = I18N[currentLang];
    const row = el("article", `row side-${ev.side} cat-${ev.category}`);
    row.dataset.eventIdx = String(idx);
    const [iconId, avCls, userName] = avatarInfo(ev);
    const av = el("div", `avatar ${avCls}`);
    av.setAttribute("role", "img");
    av.setAttribute("aria-label", userName);
    av.title = translateActor(ev.actor, currentLang);
    av.appendChild(makeIconSvg(iconId));

    const avChip = el("span", `avatar-chip ${avCls}`);
    avChip.setAttribute("aria-hidden", "true");
    avChip.appendChild(makeIconSvg(iconId));

    const wrap = el("div", "bubble-wrap");
    const metaBar = el("div", "bubble-meta");
    const actorNode = el("span", "actor", userName);
    actorNode.title = translateActor(ev.actor, currentLang);
    const badgeText = translateBadge(ev.badge, currentLang);
    if (ev.side === "artex") {
      metaBar.appendChild(avChip);
      metaBar.appendChild(actorNode);
      metaBar.appendChild(el("span", "badge", badgeText));
      metaBar.appendChild(el("span", "clock", ev.clock));
    } else {
      metaBar.appendChild(el("span", "clock", ev.clock));
      metaBar.appendChild(el("span", "badge", badgeText));
      metaBar.appendChild(actorNode);
      metaBar.appendChild(avChip);
    }
    wrap.appendChild(metaBar);

    const bubble = el("div", "bubble");
    const enText = ev.lines.join("\n");
    const hasJa = Boolean(ev.lines_ja && ev.lines_ja.length);
    const jaText = hasJa ? ev.lines_ja.join("\n") : enText;
    let showingOrig = false;
    const displayText = (currentLang === "ja" && hasJa) ? jaText : enText;

    const isMono = ev.category === "tool" || ev.category === "tool_result" || ev.side === "kunato";
    const body = el("div", `bubble-body${isMono ? " mono" : ""}`, displayText);
    const shouldCollapse = ev.thinking && (displayText.length > 360 || displayText.split("\n").length > 6);
    if (shouldCollapse) body.classList.add("collapsed");
    bubble.appendChild(body);

    const showOrigBtn = currentLang === "ja" && hasJa && ev.side === "artex";
    if (shouldCollapse || showOrigBtn) {
      const actions = el("div", "bubble-actions");
      if (shouldCollapse) {
        const toggle = el("button", "expand-btn", t.expand_thought);
        toggle.type = "button";
        toggle.addEventListener("click", () => {
          const closed = body.classList.toggle("collapsed");
          toggle.textContent = closed ? t.expand_thought : t.collapse_thought;
        });
        actions.appendChild(toggle);
      }
      if (showOrigBtn) {
        const origBtn = el("button", "expand-btn orig-btn", t.show_en_orig);
        origBtn.type = "button";
        origBtn.addEventListener("click", () => {
          showingOrig = !showingOrig;
          body.textContent = showingOrig ? enText : jaText;
          origBtn.textContent = showingOrig ? t.show_ja_trans : t.show_en_orig;
        });
        actions.appendChild(origBtn);
      }
      bubble.appendChild(actions);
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

  const renderFeed = () => {
    const t = I18N[currentLang];
    const filtered = getFiltered();
    feed.textContent = "";
    statusLine.textContent = t.status_line(filtered.length, allEvents.length);
    if (!filtered.length) {
      feed.appendChild(el("div", "empty-state", t.empty_state));
      return;
    }
    const frag = document.createDocumentFragment();
    let lastBucket = null;
    filtered.forEach((ev, i) => {
      const bucket = Math.floor(ev.ts / 300);
      if (bucket !== lastBucket) {
        frag.appendChild(el("div", "time-divider", ev.clock));
        lastBucket = bucket;
      }
      frag.appendChild(buildRow(ev, i));
    });
    feed.appendChild(frag);
  };

  const renderAll = () => {
    renderStaticChrome();
    renderHero();
    renderHeatmap();
    renderFindings();
    renderRulesPanel();
    renderFilterButtons();
    renderFeed();
  };

  const setLang = (lang) => {
    if (lang !== "en" && lang !== "ja") return;
    currentLang = lang;
    try { localStorage.setItem("kunato-timeline-lang", lang); } catch (_) {}
    renderAll();
  };

  // Mobile sheet toggles & desktop stats toggle
  mobileStatsBtn.addEventListener("click", () => {
    setSheet(openSheet === "stats" ? null : "stats");
  });
  mobileFilterBtn.addEventListener("click", () => {
    setSheet(openSheet === "filter" ? null : "filter");
  });
  mobileLangBtn.addEventListener("click", () => {
    setLang(currentLang === "ja" ? "en" : "ja");
  });
  sheetBackdrop.addEventListener("click", () => setSheet(null));
  statsSheetClose.addEventListener("click", () => setSheet(null));
  filterSheetClose.addEventListener("click", () => setSheet(null));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && openSheet !== null) setSheet(null);
  });

  desktopStatsToggle.addEventListener("click", () => {
    document.body.classList.toggle("desktop-stats-collapsed");
    updateDesktopStatsButton();
  });

  clearFilterBtn.addEventListener("click", () => {
    activeFilter = "all";
    searchTerm = "";
    searchInput.value = "";
    hideThink = false;
    hideThinkBox.checked = false;
    decoyCursor = -1;
    renderFilterButtons();
    updateMobileBarState();
    renderFeed();
  });

  // Auto-hide mobile top bar while scrolling down so the timeline uses 100% of the viewport
  let lastScrollY = window.scrollY || 0;
  window.addEventListener("scroll", () => {
    if (openSheet !== null) return;
    const curY = window.scrollY || 0;
    const delta = curY - lastScrollY;
    if (curY <= 48 || delta < -6) {
      mobileBar.classList.remove("bar-hidden");
    } else if (delta > 10 && curY > 72) {
      mobileBar.classList.add("bar-hidden");
    }
    lastScrollY = curY;
  }, { passive: true });

  searchInput.addEventListener("input", () => {
    searchTerm = searchInput.value.trim().toLowerCase();
    updateMobileBarState();
    renderFeed();
  });

  hideThinkBox.addEventListener("change", () => {
    hideThink = hideThinkBox.checked;
    updateMobileBarState();
    renderFeed();
  });

  themeBtn.addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("kunato-timeline-theme", next); } catch (_) {}
    updateThemeButton();
  });

  const jumpToIndex = (rawIdx) => {
    if (rawIdx < 0) return;
    activeFilter = "all";
    searchTerm = "";
    searchInput.value = "";
    hideThink = false;
    hideThinkBox.checked = false;
    renderFilterButtons();
    updateMobileBarState();
    renderFeed();
    const target = feed.querySelector(`[data-event-idx="${rawIdx}"]`);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
  };

  jumpDecoyBtn.addEventListener("click", () => {
    setSheet(null);
    const filtered = getFiltered();
    const decoyIndices = [];
    filtered.forEach((ev, idx) => { if (ev.decoy) decoyIndices.push(idx); });
    if (!decoyIndices.length) return;
    decoyCursor = (decoyCursor + 1) % decoyIndices.length;
    const targetIdx = decoyIndices[decoyCursor];
    const target = feed.querySelector(`[data-event-idx="${targetIdx}"]`);
    if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
  });

  renderAll();
})();
</script>
</body>
</html>
"""
