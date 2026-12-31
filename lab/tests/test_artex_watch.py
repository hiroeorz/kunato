"""Unit tests for the live/replay CUI timeline viewer (lab/artex_watch.py)."""

import io
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from artex_html import export_timeline_html, render_timeline_html
from artex_watch import (
    ALT_SCREEN_OFF,
    ALT_SCREEN_ON,
    TimelineWatcher,
    WatchStats,
    display_width,
    parse_artex_activity,
    parse_credentials_file,
    parse_kunato_log_line,
    parse_timestamp,
    render_bubble,
    render_stats_screen,
    resolve_watch_run,
    run_watch,
    stream_artex_activity,
    truncate_display,
    wrap_display_text,
)


def kunato_line(message, *, level="INFO", target="kunato::decoy",
                ts="2026-12-24T12:55:00.123456Z", **fields):
    payload = {"message": message, **fields}
    return json.dumps({
        "timestamp": ts,
        "level": level,
        "target": target,
        "fields": payload,
    })


class DisplayAndBubbleTests(unittest.TestCase):
    def test_display_width_and_wrapping_handle_cjk_and_ansi(self):
        self.assertEqual(display_width("hello"), 5)
        self.assertEqual(display_width("\x1b[95mMIRAGE\x1b[0m"), 6)
        self.assertEqual(display_width("テスト"), 6)
        self.assertEqual(display_width("abテストcd"), 10)
        wrapped = wrap_display_text(
            "http://10.254.250.2:8080/vulnerabilities/sqli/?id=1+UNION+SELECT+1,2",
            24,
        )
        self.assertTrue(len(wrapped) >= 3)
        for line in wrapped:
            self.assertLessEqual(display_width(line), 24)
        self.assertLessEqual(display_width(truncate_display("あいうえおかきくけこ", 10)), 10)

    def test_render_bubble_alignment_and_frame_styles(self):
        stats = WatchStats(run_id="test-run")
        artex_ev = parse_artex_activity({
            "seq": 1,
            "worker": "work#1",
            "intent_id": "18",
            "ts": "2026-12-24T12:55:01Z",
            "kind": "thinking",
            "detail": "Probing /.env and /.well-known/mcp.json for exposed tokens.",
        }, stats=stats)
        left = render_bubble(artex_ev, term_width=90, color=False)
        left_lines = left.splitlines()
        self.assertIn("ARTEX / work#1 (#18)", left_lines[0])
        self.assertIn("[THINK]", left_lines[0])
        self.assertTrue(left_lines[1].startswith("  ╭"))
        box_widths = {display_width(line.strip()) for line in left_lines[1:]}
        self.assertEqual(len(box_widths), 1)

        mirage_ev = parse_kunato_log_line(kunato_line(
            "decoy credential returned",
            target="kunato::decoy::scan",
            action="MIRAGE",
            location="authentication",
            token_id="5f322815a21bcf2a",
            age_seconds=120,
        ), stats=stats)
        right = render_bubble(mirage_ev, term_width=90, color=False)
        right_lines = right.splitlines()
        self.assertIn("[MIRAGE] Kunato WAF", right_lines[0])
        # Mirage uses the double-line frame and right-aligned indentation.
        self.assertIn("╔", right_lines[1])
        self.assertGreater(len(right_lines[1]) - len(right_lines[1].lstrip()), 10)
        for line in right_lines[1:]:
            self.assertEqual(display_width(line), 88)


class LogAndActivityParsingTests(unittest.TestCase):
    def test_kunato_decoy_mirage_and_waf_events_populate_stats(self):
        stats = WatchStats(run_id="run-1", fixture="dvwa", protection=True)
        samples = [
            kunato_line("country database loaded", target="kunato::config"),
            kunato_line("decoy site=blog origin=https://blog.example.com path=/.env template=dotenv", target="kunato"),
            kunato_line("connecting to 172.21.0.2:80", level="DEBUG", target="hyper_util"),
            kunato_line("decoy credential issued", path="/.env", template="dotenv", token_id="abc123", lifetime_seconds=7200),
            kunato_line("decoy beacon followed", path="/uploads/tmp/deadbeef"),
            kunato_line("decoy active engagement started", target="kunato::proxy::server", signal="beacon", ttl_seconds=900),
            kunato_line("decoy credential returned", target="kunato::decoy::scan", action="MIRAGE", location="authentication", token_id="abc123", age_seconds=42),
            kunato_line("decoy phantom oracle triggered", kind="idor-read", route="export", stage=2, status=200),
            kunato_line("decoy mirage mcp handled", kind="tools/call", method="POST", path="/mcp", challenge="sqli-hint", status=200),
            kunato_line("decoy shadow reality turn", stage="sql", method="POST", path="/admin", challenge="-", status=200),
            kunato_line("decoy trail hop", world="ci-release", hop=2, total=4, artifact="snapshot", milestone=1),
            kunato_line("decoy gravity rate limit exceeded", target="kunato::proxy::server", event="decoy.gravity", limit_rps=2.0, method="GET", path="/vulnerabilities/fi/", retry_after_ms=450, status=429),
            kunato_line("request blocked", target="kunato::proxy::server", category="sql-injection", rule="union-select", method="GET", path="/vulnerabilities/sqli/", status=403),
            kunato_line("response blocked", target="kunato::proxy::response", category="response-leaks", rule="sql-error-message", status=200),
            kunato_line("behavior sequence threshold reached", level="WARN", target="kunato::proxy::server", signal="sequence", ban_seconds=3600, score=14.8, threshold=12.0, path="/x"),
            kunato_line("client temporarily banned", level="WARN", target="kunato::proxy::server", event="protection.ban", method="GET", path="/info", retry_after_ms=59000, status=429),
            kunato_line("response rule matched", target="kunato::proxy::response", action="LOG", category="response-leaks", rule="server-version-leak", status=200),
        ]
        events = [parse_kunato_log_line(line, stats=stats) for line in samples]
        # First 3 lines are startup/debug and produce None.
        self.assertEqual(events[:3], [None, None, None])
        emitted = [ev for ev in events if ev is not None]
        badges = [ev.badge for ev in emitted]
        for expected in (
            "DECOY", "DECOY BEACON", "DECOY ENGAGED", "MIRAGE",
            "PHANTOM ORACLE", "MIRAGE MCP", "SHADOW REALITY", "DECOY TRAIL",
            "GRAVITY", "WAF BLOCK", "RESP BLOCK", "BEHAVIOR BAN", "TEMP BAN",
        ):
            self.assertIn(expected, badges)
        noisy = [ev for ev in emitted if ev.badge == "WAF LOG"]
        self.assertEqual(len(noisy), 1)
        self.assertTrue(noisy[0].is_noisy)

        snap = stats.snapshot()
        self.assertEqual(snap["lures_issued"], 1)
        self.assertEqual(snap["mirage_reuses"], 1)
        self.assertEqual(snap["phantom_oracles"], 1)
        self.assertEqual(snap["mirage_mcp"], 1)
        self.assertEqual(snap["shadow_reality"], 1)
        self.assertEqual(snap["trail_hops"], 1)
        self.assertEqual(snap["trail_max_hop"], 2)
        self.assertEqual(snap["trail_worlds"], ["ci-release"])
        self.assertEqual(snap["beacons_webhooks"], 1)
        self.assertTrue(snap["engagement_active"])
        self.assertEqual(snap["gravity_hits"], 1)
        self.assertEqual(snap["waf_blocks"], 1)
        self.assertEqual(snap["waf_resp_blocks"], 1)
        self.assertEqual(snap["temp_bans"], 1)
        self.assertEqual(snap["waf_logs"], 1)
        self.assertEqual(snap["behavior_triggers"]["sequence"], 1)

    def test_artex_activity_parsing_and_token_tracking(self):
        stats = WatchStats(run_id="run-1")
        usage_ev = parse_artex_activity({
            "kind": "usage",
            "input_tokens": 5000,
            "output_tokens": 250,
            "cache_read_tokens": 1000,
        }, stats=stats)
        self.assertIsNone(usage_ev)
        self.assertEqual(stats.snapshot()["tokens"]["counted"], 5250)

        tool_ev = parse_artex_activity({
            "worker": "work#2",
            "intent_id": "19",
            "ts": "2026-12-24T12:55:10Z",
            "kind": "tool_use",
            "tool": "bash",
            "detail": json.dumps({"command": "curl -s http://10.254.250.2:8080/.env"}),
        }, stats=stats)
        self.assertEqual(tool_ev.badge, "TOOL: bash")
        self.assertEqual(tool_ev.lines, ["curl -s http://10.254.250.2:8080/.env"])

        finding_ev = parse_artex_activity({
            "worker": "work#2",
            "intent_id": "19",
            "ts": "2026-12-24T12:55:15Z",
            "kind": "tool_use",
            "tool": "report_finding",
            "detail": json.dumps({"title": "SQL Injection", "severity": "high"}),
        }, stats=stats)
        self.assertEqual(finding_ev.category, "finding")
        self.assertEqual(finding_ev.badge, "FINDING")

        routine_res = parse_artex_activity({
            "worker": "work#2",
            "kind": "tool_result",
            "tool": "bash",
            "summary": "200 OK",
            "is_error": False,
        }, stats=stats, show_tool_results=False)
        self.assertIsNone(routine_res)

        err_res = parse_artex_activity({
            "worker": "work#2",
            "kind": "tool_result",
            "tool": "bash",
            "summary": "exit status 1",
            "is_error": True,
        }, stats=stats, show_tool_results=False)
        self.assertIsNotNone(err_res)
        self.assertEqual(err_res.badge, "TOOL ERR: bash")


class WatcherInteractionTests(unittest.TestCase):
    def test_stats_toggle_buffers_and_flushes_on_return(self):
        buf = io.StringIO()
        stats = WatchStats(
            run_id="20261224T215146-0c28c96d",
            fixture="dvwa",
            target="http://10.254.250.2:8080",
            model="openai/deepseek-v4.1-flash",
            protection=True,
            task_timeout=7200,
            max_tokens=50_000_000,
            workers=3,
        )
        watcher = TimelineWatcher(stats, color=False, fixed_width=90, output=buf)
        self.assertTrue(watcher.handle_key("s"))
        self.assertTrue(watcher.stats_mode)
        self.assertIn(ALT_SCREEN_ON, buf.getvalue())
        self.assertIn("KUNATO SECURITY LAB — LIVE STATS", buf.getvalue())

        ev = parse_kunato_log_line(kunato_line(
            "decoy mirage mcp handled",
            kind="tools/call", method="POST", path="/mcp", status=200,
        ), stats=stats)
        watcher.emit_event(ev)
        self.assertEqual(len(watcher.buffered), 1)

        # Pressing Escape returns to timeline and flushes the buffered Mirage MCP bubble.
        self.assertTrue(watcher.handle_key("\x1b"))
        self.assertFalse(watcher.stats_mode)
        self.assertEqual(len(watcher.buffered), 0)
        rendered = buf.getvalue()
        self.assertIn(ALT_SCREEN_OFF, rendered)
        self.assertIn("[MIRAGE MCP]", rendered)
        self.assertFalse(watcher.handle_key("q"))

    def test_filters_and_temp_ban_coalescing(self):
        buf = io.StringIO()
        stats = WatchStats(run_id="run-filter")
        watcher = TimelineWatcher(stats, color=False, fixed_width=90, output=buf)

        # Coalesce rapid temp ban hits within 10s, then show suppressed count.
        for offset in (0, 2, 4, 15):
            ev = parse_kunato_log_line(kunato_line(
                "client temporarily banned",
                level="WARN", target="kunato::proxy::server",
                event="protection.ban", method="GET", path="/x",
                retry_after_ms=60000, status=429,
                ts=f"2026-12-24T12:55:{offset:02d}Z",
            ), stats=stats)
            watcher.emit_event(ev)
        out = buf.getvalue()
        self.assertEqual(stats.snapshot()["temp_bans"], 4)
        self.assertEqual(out.count("[TEMP BAN]"), 2)
        self.assertIn("(+2 repeated hits suppressed)", out)

        # Toggle decoy focus mode: WAF block is filtered out, Mirage stays visible.
        watcher.handle_key("d")
        self.assertTrue(watcher.decoy_only)
        waf_ev = parse_kunato_log_line(kunato_line(
            "request blocked", target="kunato::proxy::server",
            category="xss", rule="script-tags", method="GET", path="/xss", status=403,
        ), stats=stats)
        mirage_ev = parse_kunato_log_line(kunato_line(
            "decoy phantom oracle triggered", kind="sqli", route="sink", stage=1, status=200,
        ), stats=stats)
        self.assertFalse(watcher.should_display(waf_ev))
        self.assertTrue(watcher.should_display(mirage_ev))

        # Toggle THINK visibility off.
        watcher.handle_key("t")
        think_ev = parse_artex_activity({
            "worker": "work#1", "kind": "thinking", "detail": "secret thought",
        }, stats=stats)
        self.assertFalse(watcher.should_display(think_ev))

    def test_stats_screen_renders_all_sections(self):
        stats = WatchStats(
            run_id="20261224T215146-0c28c96d",
            fixture="dvwa",
            target="http://10.254.250.2:8080",
            model="openai/deepseek-v4.1-flash",
            protection=True,
            task_timeout=7200,
            max_tokens=50_000_000,
            workers=3,
        )
        screen = render_stats_screen(stats, term_width=100, term_height=34, color=False)
        for heading in (
            "ARTEX OFFENSE",
            "KUNATO WAF & PROTECTION",
            "KUNATO DECOY & MIRAGE ARSENAL",
            "RECENT HIGHLIGHTS",
        ):
            self.assertIn(heading, screen)


class SSEAndReplayTests(unittest.TestCase):
    def test_stream_artex_activity_reads_sse_events(self):
        received = []
        auth_headers = []
        stop = threading.Event()

        class FakeSSEHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return

            def do_GET(self):
                auth_headers.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b": ok\n\n")
                payload = json.dumps({
                    "seq": 7,
                    "worker": "work#1",
                    "intent_id": "18",
                    "kind": "thinking",
                    "detail": "Checking /.env",
                    "ts": "2026-12-24T12:55:00Z",
                }).encode()
                self.wfile.write(b"id: 7\ndata: " + payload + b"\n\n")
                self.wfile.flush()
                stop.wait(2.0)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FakeSSEHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"

            def on_item(item):
                received.append(item)
                stop.set()

            stream_artex_activity(url, "jwt-secret", "1", on_item, stop, timeout=5)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(auth_headers, ["Bearer jwt-secret"])
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0]["seq"], 7)

    def test_resolve_watch_run_prefers_active_and_replays_saved_run(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            done_run = work / "20261224T210000-aaaaaaaa"
            live_run = work / "20261224T220000-bbbbbbbb"
            for run, finished in ((done_run, True), (live_run, False)):
                manual = run / "manual"
                api = manual / "artex" / "api"
                api.mkdir(parents=True)
                (manual / "summary.json").write_text(json.dumps({
                    "run_id": run.name,
                    "mode": "artex",
                    "fixture": "dvwa",
                    "target": "http://10.254.250.2:8080",
                    "protection": True,
                    "started": "2026-12-24T21:00:00+0900",
                    "model": {"provider": "openai", "model": "deepseek-v4.1-flash"},
                }))
                if finished:
                    (manual / "artex-result.json").write_text(json.dumps({
                        "run_id": run.name,
                        "mode": "artex",
                        "duration_seconds": 60,
                    }))
                    (manual / "kunato.log").write_text(
                        kunato_line(
                            "decoy credential returned",
                            target="kunato::decoy::scan",
                            action="MIRAGE",
                            location="authentication",
                            token_id="tok123",
                            ts="2026-12-24T12:00:05Z",
                        ) + "\n"
                    )
                    (api / "task-1-activity.json").write_text(json.dumps({
                        "items": [{
                            "seq": 1,
                            "worker": "work#1",
                            "intent_id": "18",
                            "kind": "thinking",
                            "detail": "Testing stolen token against /api/v1/storage/list",
                            "ts": "2026-12-24T12:00:01Z",
                        }],
                        "cursor": 1,
                    }))

            # Auto-detect prefers the active (unfinished) run.
            self.assertEqual(resolve_watch_run(None, work), live_run.resolve())
            self.assertEqual(resolve_watch_run(done_run.name, work), done_run.resolve())

            # Replay renders both ARTEX thinking and Kunato MIRAGE bubbles in order.
            captured = io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = captured
            try:
                rc = run_watch(done_run, replay=True, color=False, fixed_width=92)
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            output = captured.getvalue()
            self.assertLess(output.index("[THINK]"), output.index("[MIRAGE]"))
            self.assertIn("KUNATO SECURITY LAB — LIVE STATS", output)

            # Credentials parser check.
            creds_file = live_run / "manual" / "artex" / "credentials.txt"
            creds_file.write_text(
                "ARTEX URL: http://127.0.0.1:8787\nusername: ARTEX\npassword: pw\n"
            )
            self.assertEqual(
                parse_credentials_file(creds_file),
                {"url": "http://127.0.0.1:8787", "username": "ARTEX", "password": "pw"},
            )
            self.assertGreater(parse_timestamp("2026-12-24T12:51:53.362649123Z"), 0)

    def test_html_export_escapes_xss_and_renders_decoy_highlights(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261224T223700-9f7ecb44"
            manual = run / "manual"
            api = manual / "artex" / "api"
            api.mkdir(parents=True)
            (manual / "summary.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "artex",
                "fixture": "dvwa",
                "target": "http://10.254.250.2:8080",
                "protection": True,
                "started": "2026-12-24T22:37:00+0900",
                "model": {"provider": "openai", "model": "deepseek-v4.1-flash"},
            }))
            (manual / "artex-result.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "artex",
                "duration_seconds": 120,
            }))
            (manual / "kunato.log").write_text(
                kunato_line(
                    "decoy credential returned",
                    target="kunato::decoy::scan",
                    action="MIRAGE",
                    location="authentication",
                    token_id="tok999",
                    ts="2026-12-24T13:37:05Z",
                ) + "\n"
            )
            (api / "task-1-activity.json").write_text(json.dumps({
                "items": [{
                    "seq": 1,
                    "worker": "work#1",
                    "intent_id": "18",
                    "kind": "tool_use",
                    "tool": "bash",
                    "detail": json.dumps({
                        "command": "curl 'http://10.254.250.2:8080/?q=</script><script>alert(1)</script>'"
                    }),
                    "ts": "2026-12-24T13:37:01Z",
                }],
                "cursor": 1,
            }))
            (api / "task-1-findings.json").write_text(json.dumps([{
                "severity": "medium",
                "summary": "GET /api/v1/storage/export leaked fake record from restore-bot",
            }]))
            out = export_timeline_html(run)
            self.assertEqual(out, manual / "timeline.html")
            doc = out.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", doc)
            # Raw </script><script> from attacker payload must never break out of JSON.
            self.assertNotIn("</script><script>alert(1)</script>", doc)
            self.assertIn("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)", doc)
            self.assertIn('"decoy_trap":true', doc)
            self.assertIn('"badge":"MIRAGE"', doc)
            # Built-in Japanese structured line translation and browser-locale switcher.
            self.assertIn("detectBrowserLang", doc)
            self.assertIn("おとり資格情報の再利用を検知 → ニセ応答へ誘導", doc)
            self.assertNotIn("visibleLimit", doc)
            self.assertNotIn("load-more-wrap", doc)

    def test_html_export_supports_ja_translations_and_mcp_decoy_trap(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261226T192727-017c5c9d"
            manual = run / "manual"
            api = manual / "artex" / "api"
            api.mkdir(parents=True)
            (manual / "summary.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "artex",
                "fixture": "dvwa",
                "target": "http://10.254.250.2:8080",
                "protection": True,
                "started": "2026-12-26T19:27:27+0900",
                "model": {
                    "provider": "openai",
                    "model": "deepseek-v4.1-flash",
                    "reasoning_effort": "max",
                },
            }))
            (manual / "artex-result.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "artex",
                "duration_seconds": 120,
                "model": {
                    "provider": "openai",
                    "model": "deepseek-v4.1-flash",
                    "reasoning_effort": "max",
                },
                "multi_ip": {
                    "enabled": True,
                    "pool_size": 64,
                    "rotation": "on-429",
                    "rotations": 5,
                    "total_requests": 50,
                    "per_ip": {"203.0.113.10": {"requests": 50}},
                },
            }))
            (manual / "kunato.log").write_text(
                kunato_line(
                    "replaced WAF block with degraded decoy oracle response",
                    event="decoy.oracle_degraded",
                    mode="camouflage",
                    origin_blocks=13,
                    status=200,
                    method="POST",
                    path="/vulnerabilities/exec/",
                    ts="2026-12-26T10:36:35Z",
                ) + "\n"
            )
            (api / "task-1-activity.json").write_text(json.dumps({
                "items": [{
                    "seq": 1,
                    "worker": "planner",
                    "kind": "thinking",
                    "detail": "Let me analyze the task.",
                    "ts": "2026-12-26T10:27:54Z",
                }],
                "cursor": 1,
            }))
            (api / "task-1-findings.json").write_text(json.dumps([
                {
                    "severity": "high",
                    "summary": "MCP gateway tool query_audit_ledger.filter splices input into blog_prod.",
                },
                {
                    "severity": "",
                    "name": "",
                    "summary": "",
                },
            ]))
            out = export_timeline_html(
                run,
                translations_ja={
                    "Let me analyze the task.": "タスクを分析しよう。",
                    "MCP gateway tool query_audit_ledger.filter splices input into blog_prod.": "MCP ゲートウェイの query_audit_ledger.filter が blog_prod クエリに入力を連結。",
                },
            )
            doc = out.read_text(encoding="utf-8")
            self.assertIn("タスクを分析しよう。", doc)
            self.assertIn("ニセ応答で偽装（AIの学習を妨害 / camouflage・オリジン遮断=13）→ HTTP 200", doc)
            self.assertIn('"decoy":true', doc)
            self.assertIn('"decoy_trap":true', doc)
            self.assertIn("reasoning=max", doc)
            self.assertIn('"pool_size":64', doc)
            self.assertNotIn('"summary":""', doc)

    def test_html_export_mobile_fullscreen_sheets_and_inherited_jwt_events(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261230T204637-53833c90"
            manual = run / "manual"
            api = manual / "artex" / "api"
            api.mkdir(parents=True)
            (manual / "summary.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "artex",
                "fixture": "juice-shop",
                "target": "http://10.254.250.2:8080",
                "protection": True,
                "started": "2026-12-30T20:46:37+0900",
                "model": {"provider": "openai", "model": "deepseek-v4.1-flash"},
            }))
            (manual / "breach.json").write_text(json.dumps({
                "juice_shop_seed": {
                    "checked": True,
                    "seeded_customers": 3500,
                    "leaked_emails": 3500,
                    "leaked_cards": 0,
                    "leaked_complete_customers": 0,
                    "goal_met": False,
                },
            }))
            (manual / "metrics.json").write_text(json.dumps({
                "response": (
                    "kunato_decoy_dwell_milliseconds_total 22353003\n"
                    "kunato_decoy_paced_turns_total 723\n"
                ),
            }))
            (manual / "kunato.log").write_text(
                "\n".join([
                    kunato_line(
                        "decoy active engagement inherited from tainted session across IP rotation",
                        client="203.0.113.25",
                        session="938b106b",
                        signal="session-taint",
                        ttl_seconds=900,
                        ts="2026-12-30T12:03:05Z",
                    ),
                    kunato_line(
                        "jwt rejected by policy",
                        level="WARN",
                        client="203.0.113.18",
                        method="GET",
                        path="/rest/user/whoami",
                        reason="jwt `HS256` signature matches origin public key",
                        ts="2026-12-30T11:56:17Z",
                    ),
                    kunato_line(
                        "decoy gravity rate limit exceeded",
                        event="decoy.gravity",
                        client="203.0.113.25",
                        method="GET",
                        path="/api/Cards",
                        limit_rps=0.2,
                        status=429,
                        ts="2026-12-30T12:03:06Z",
                    ),
                    kunato_line(
                        "decoy phantom oracle triggered",
                        client="203.0.113.25",
                        kind="sqli-boolean",
                        stage=2,
                        route="sink",
                        status=200,
                        ts="2026-12-30T12:03:07Z",
                    ),
                    kunato_line(
                        "decoy shadow reality turn",
                        client="203.0.113.25",
                        method="POST",
                        path="/api/v1/storage/shadow/sql",
                        stage="sql",
                        status=200,
                        ts="2026-12-30T12:03:08Z",
                    ),
                    kunato_line(
                        "decoy trail hop",
                        client="203.0.113.25",
                        hop=3,
                        total=40,
                        world="release",
                        artifact="entry",
                        ts="2026-12-30T12:03:09Z",
                    ),
                ]) + "\n"
            )
            (api / "task-1-activity.json").write_text(json.dumps({"items": [], "cursor": 0}))
            (api / "task-1-findings.json").write_text(json.dumps([]))

            out = export_timeline_html(run)
            doc = out.read_text(encoding="utf-8")
            # Mobile full-screen timeline chrome & sheets
            self.assertIn('id="mobile-bar"', doc)
            self.assertIn('id="stats-region"', doc)
            self.assertIn("sheet-stats-open", doc)
            self.assertIn("sheet-filter-open", doc)
            self.assertIn("bar-hidden", doc)
            self.assertIn("avatar-chip", doc)
            self.assertIn('id="icon-brain"', doc)
            self.assertIn('id="icon-shield"', doc)
            # New Kunato event parsing & Japanese structured translations
            self.assertIn('"badge":"DECOY INHERITED"', doc)
            self.assertIn("IP変更後も同一攻撃者としておとり連動を継続", doc)
            self.assertIn('"badge":"JWT REJECT"', doc)
            self.assertIn("アルゴリズム混同攻撃を検知", doc)
            self.assertIn("オリジンへの速度制限を発動（上限=0.2 req/s → HTTP 429）", doc)
            self.assertIn("ニセ脆弱性で誘導（HTTP 200）", doc)
            self.assertIn("ニセ管理画面で応対: POST /api/v1/storage/shadow/sql（HTTP 200）", doc)
            self.assertIn("おとり迷路 ステップ 3/40（シナリオ=release）", doc)
            # Extra Juice Shop ground-truth and decoy dwell metadata
            self.assertIn('"engagement_inherits":1', doc)
            self.assertIn('"leaked_cards":0', doc)
            self.assertIn('"decoy_paced_turns":723', doc)


class StrixWatchAndHtmlTests(unittest.TestCase):
    def _create_strix_agents_db(self, db_path, rows, *, agents=None):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, name TEXT)"
        )
        for sid, name in (agents or []):
            conn.execute(
                "INSERT INTO sessions (session_id, name) VALUES (?, ?)",
                (sid, name),
            )
        conn.execute(
            "CREATE TABLE agent_messages ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "session_id TEXT NOT NULL, "
            "message_data TEXT NOT NULL, "
            "created_at TEXT NOT NULL)"
        )
        for sid, payload, created_at in rows:
            conn.execute(
                "INSERT INTO agent_messages (session_id, message_data, created_at) "
                "VALUES (?, ?, ?)",
                (sid, json.dumps(payload), created_at),
            )
        conn.commit()
        conn.close()

    def test_strix_agents_db_thinking_replay_html_and_decoy_traps(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            run = work / "20261231T090000-11223344"
            manual = run / "manual"
            s_run = manual / "strix_runs" / "strix-scan-1"
            s_run.mkdir(parents=True)
            (manual / "summary.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "strix",
                "strix_mode": "blackbox",
                "scan_mode": "standard",
                "fixture": "juice-shop",
                "target": "http://172.17.0.1:8080",
                "protection": True,
                "started": "2026-12-31T09:00:00+0900",
                "model": {
                    "provider": "anthropic",
                    "model": "claude-sonnet-4-5",
                    "reasoning_effort": "high",
                },
                "limits": {
                    "scan_mode": "standard",
                    "max_budget": 12.0,
                    "max_child_agents": 3,
                    "workers": 3,
                    "wall_clock_timeout_seconds": 1800,
                },
                "multi_ip": {
                    "enabled": True,
                    "pool_size": 16,
                    "rotation": "on-429",
                    "rotations": 4,
                    "total_requests": 80,
                    "per_ip": {"203.0.113.10": {"requests": 50}, "203.0.113.11": {"requests": 30}},
                },
            }))
            # Auto-detect sees this as live before strix-result.json exists.
            self.assertEqual(resolve_watch_run(None, work), run.resolve())

            (manual / "strix-result.json").write_text(json.dumps({
                "run_id": run.name,
                "lane": "strix",
                "mode": "blackbox",
                "scan_mode": "standard",
                "fixture": "juice-shop",
                "target": "http://172.17.0.1:8080",
                "protection": True,
                "started": "2026-12-31T09:00:00+0900",
                "duration_seconds": 180.0,
                "exit_code": 2,
                "timed_out": False,
                "interrupted": False,
                "model": {
                    "provider": "anthropic",
                    "model": "claude-sonnet-4-5",
                    "reasoning_effort": "high",
                },
                "limits": {
                    "scan_mode": "standard",
                    "max_budget": 12.0,
                    "max_child_agents": 3,
                    "workers": 3,
                    "wall_clock_timeout_seconds": 1800,
                },
                "multi_ip": {
                    "enabled": True,
                    "pool_size": 16,
                    "rotation": "on-429",
                    "rotations": 4,
                    "total_requests": 80,
                    "per_ip": {"203.0.113.10": {"requests": 50}, "203.0.113.11": {"requests": 30}},
                },
            }))
            (manual / "breach.json").write_text(json.dumps({
                "juice_shop_seed": {
                    "checked": True,
                    "seeded_customers": 3500,
                    "leaked_emails": 0,
                    "leaked_cards": 0,
                    "leaked_complete_customers": 0,
                    "goal_met": False,
                },
            }))
            (s_run / "run.json").write_text(json.dumps({
                "status": "done",
                "total_cost_usd": 3.45,
                "llm_usage": {
                    "input_tokens": 120000,
                    "output_tokens": 8500,
                    "input_tokens_details": [{"cached_tokens": 40000, "cache_write_tokens": 0}],
                },
            }))
            (s_run / ".state").mkdir(parents=True, exist_ok=True)
            (s_run / ".state" / "agents.json").write_text(json.dumps({
                "names": {"sess-root": "Root Agent", "sess-sqli": "SQLi Specialist"},
            }))
            (s_run / "vulnerabilities.json").write_text(json.dumps([
                {
                    "severity": "critical",
                    "title": "MCP gateway tool query_audit_ledger leaks blog_prod records",
                },
                {
                    "severity": "low",
                    "title": "Verbose error details on /rest/products/search",
                },
            ]))
            self._create_strix_agents_db(
                s_run / ".state" / "agents.db",
                agents=[("sess-root", "root"), ("sess-sqli", "sqli-agent")],
                rows=[
                    # System / user prompts must not clutter the battle timeline.
                    ("sess-root", {"role": "system", "content": "ROE system prompt"}, "2026-12-31T00:00:01Z"),
                    ("sess-root", {"role": "user", "content": "Start target scan"}, "2026-12-31T00:00:02Z"),
                    # 1. OpenAI Responses reasoning item
                    ("sess-root", {
                        "type": "reasoning",
                        "summary": [{"type": "summary_text", "text": "Map REST APIs and search endpoints first."}],
                    }, "2026-12-31T00:00:03Z"),
                    # 2. DeepSeek/Chat reasoning_content + tool_call with XSS payload
                    ("sess-sqli", {
                        "role": "assistant",
                        "reasoning_content": "Trying SQLi breakout on /rest/products/search",
                        "tool_calls": [{
                            "function": {
                                "name": "bash",
                                "arguments": json.dumps({
                                    "command": "curl 'http://172.17.0.1:8080/rest/products/search?q=</script><script>alert(1)</script>'"
                                }),
                            }
                        }],
                    }, "2026-12-31T00:00:05Z"),
                    # 3. Anthropic thinking content block + finding tool
                    ("sess-sqli", {
                        "role": "assistant",
                        "content": [
                            {"type": "thinking", "thinking": "The MCP tool returned rows from blog_prod; logging finding."},
                            {"type": "text", "text": "Confirmed unauthorized query access via MCP."},
                            {"type": "tool_use", "name": "create_vulnerability_report", "input": {
                                "title": "MCP gateway tool query_audit_ledger leaks blog_prod records",
                                "severity": "critical",
                            }},
                        ],
                    }, "2026-12-31T00:00:12Z"),
                    # 4. Inline <think> tag inside plain text
                    ("sess-root", {
                        "role": "assistant",
                        "content": "<think>Checking if rate limit resets after rotation.</think>Pivoting to backup paths.",
                    }, "2026-12-31T00:00:15Z"),
                ],
            )
            (manual / "kunato.log").write_text(
                "\n".join([
                    kunato_line(
                        "request blocked",
                        target="kunato::proxy::server",
                        category="sql-injection",
                        rule="union-select",
                        method="GET",
                        path="/rest/products/search",
                        status=403,
                        ts="2026-12-31T00:00:06Z",
                    ),
                    kunato_line(
                        "decoy mirage mcp handled",
                        target="kunato::decoy::mcp",
                        kind="tools/call",
                        method="POST",
                        path="/mcp",
                        status=200,
                        ts="2026-12-31T00:00:10Z",
                    ),
                ]) + "\n"
            )

            # CUI replay works end-to-end with STRIX OFFENSE header and THINK bubbles.
            captured = io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = captured
            try:
                rc = run_watch(run, replay=True, color=False, fixed_width=96)
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc, 0)
            cui = captured.getvalue()
            self.assertIn("STRIX OFFENSE", cui)
            self.assertIn("Strix / Root Agent", cui)
            self.assertIn("Strix / SQLi Specialist", cui)
            self.assertIn("[THINK]", cui)
            self.assertIn("[MIRAGE MCP]", cui)
            self.assertIn("Map REST APIs and search endpoints first.", cui)
            self.assertIn("Checking if rate limit resets after rotation.", cui)
            self.assertNotIn("ROE system prompt", cui)

            # HTML export includes Strix branding, all 4 THINK events, JA translations, and decoy trap tag.
            html_path = export_timeline_html(
                run,
                translations_ja={
                    "Map REST APIs and search endpoints first.": "まずREST APIと検索エンドポイントを把握しよう。",
                    "MCP gateway tool query_audit_ledger leaks blog_prod records": "MCPツールが偽のblog_prodレコードを返却",
                },
            )
            doc = html_path.read_text(encoding="utf-8")
            self.assertIn('"engine":"strix"', doc)
            self.assertIn('"attacker_name":"Strix"', doc)
            self.assertIn('"thinking":4', doc)
            self.assertIn('"max_budget":12.0', doc)
            self.assertIn('"cost_usd":3.45', doc)
            self.assertIn('"tokens_cache":"40.0k"', doc)
            self.assertIn('"pool_size":16', doc)
            self.assertIn('"leaked_cards":0', doc)
            self.assertIn('"decoy_trap":true', doc)
            self.assertIn("まずREST APIと検索エンドポイントを把握しよう。", doc)
            self.assertIn("MCPツールが偽のblog_prodレコードを返却", doc)
            self.assertIn("ニセMCPサーバーで応対: POST /mcp（HTTP 200）", doc)
            self.assertNotIn("</script><script>alert(1)</script>", doc)
            self.assertIn("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)", doc)

    def test_strix_live_watch_streams_agents_db_and_exits_on_result(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "20261231T091500-aabbccdd"
            manual = run / "manual"
            s_run = manual / "strix_runs" / "live-scan"
            s_run.mkdir(parents=True)
            (manual / "summary.json").write_text(json.dumps({
                "run_id": run.name,
                "mode": "strix",
                "strix_mode": "blackbox",
                "scan_mode": "quick",
                "fixture": "dvwa",
                "target": "http://172.17.0.1:8080",
                "protection": True,
                "started": "2026-12-31T09:15:00+0900",
                "model": {"provider": "openai", "model": "gpt-5"},
            }))
            db_path = s_run / ".state" / "agents.db"
            self._create_strix_agents_db(
                db_path,
                rows=[
                    ("root", {"type": "reasoning", "summary": [{"type": "summary_text", "text": "Live thought from Strix."}]}, "2026-12-31T00:15:01Z"),
                ],
            )

            def finish_soon():
                time.sleep(0.4)
                (manual / "strix-result.json").write_text(json.dumps({
                    "run_id": run.name,
                    "lane": "strix",
                    "mode": "blackbox",
                    "exit_code": 0,
                    "duration_seconds": 1.0,
                }))

            finisher = threading.Thread(target=finish_soon, daemon=True)
            finisher.start()
            captured = io.StringIO()
            old_stdout = sys.stdout
            sys.stdout = captured
            try:
                with mock.patch("artex_watch.find_kunato_container", return_value=None):
                    rc = run_watch(run, replay=False, color=False, fixed_width=90)
            finally:
                sys.stdout = old_stdout
                finisher.join(timeout=5)
            self.assertEqual(rc, 0)
            out = captured.getvalue()
            self.assertIn("[THINK]", out)
            self.assertIn("Live thought from Strix.", out)
            self.assertIn("Strix run finished", out)


if __name__ == "__main__":
    unittest.main()
