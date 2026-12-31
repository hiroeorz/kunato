#!/usr/bin/env python3
"""Verify a generated ARTEX battle timeline HTML file for JS, UI, glossary, and translation quality."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


PROSE_ARTEX_CATEGORIES = frozenset(
    {"finding", "planner", "result", "text", "think", "error"}
)
REQUIRED_UI_MARKERS = (
    'id="icon-brain"',
    'id="icon-shield"',
    'id="mobile-bar"',
    "sheet-stats-open",
    "sheet-filter-open",
    "detectBrowserLang",
    "content-visibility",
    "bar-hidden",
    "data-event-idx",
)
FORBIDDEN_PAGING_MARKERS = (
    "load-more",
    "PAGE_SIZE",
    "show-more",
)
REQUIRED_JA_GLOSSARY_MARKERS = (
    "おとり",
    "オリジン速度制限",
    "ニセ脆弱性",
    "ニセ管理画面",
    "おとり迷路",
)
DEPRECATED_JA_TERMS = (
    "重力スロットル",
    "擬似オラクル",
    "シャドウ現実",
    "追跡ホップ",
    "囮",
)


def _check_js_syntax(js_code: str) -> tuple[bool, str]:
    node = shutil.which("node")
    if not node:
        return True, "skipped (node not found on PATH)"
    with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=True) as tmp:
        tmp.write(js_code)
        tmp.flush()
        proc = subprocess.run(
            [node, "--check", tmp.name],
            capture_output=True,
            text=True,
            check=False,
        )
    if proc.returncode != 0:
        return False, proc.stderr.strip() or proc.stdout.strip() or "node --check failed"
    return True, "ok (node --check)"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit a generated bilingual ARTEX battle timeline HTML report."
    )
    parser.add_argument("html_path", type=Path, help="Path to generated timeline HTML")
    parser.add_argument(
        "--min-finding-coverage",
        type=float,
        default=100.0,
        help="Minimum required Japanese translation percentage for findings (default: 100.0)",
    )
    parser.add_argument(
        "--min-prose-coverage",
        type=float,
        default=98.0,
        help="Minimum required Japanese translation percentage for ARTEX prose events (default: 98.0)",
    )
    parser.add_argument(
        "--min-kunato-coverage",
        type=float,
        default=100.0,
        help="Minimum required Japanese translation percentage for Kunato events (default: 100.0)",
    )
    parser.add_argument(
        "--skip-node",
        action="store_true",
        help="Skip node --check JavaScript syntax validation",
    )
    args = parser.parse_args()

    html_path = args.html_path.expanduser().resolve()
    if not html_path.is_file():
        raise SystemExit(f"error: HTML file not found: {html_path}")

    doc = html_path.read_text(encoding="utf-8")
    failures: list[str] = []

    data_match = re.search(
        r'<script id="timeline-data" type="application/json">(.*?)</script>',
        doc,
        re.DOTALL,
    )
    if not data_match:
        raise SystemExit("error: missing <script id=\"timeline-data\" type=\"application/json\"> block")

    raw_json = data_match.group(1)
    if "<" in raw_json or ">" in raw_json:
        failures.append("embedded JSON contains unescaped '<' or '>' characters")
    try:
        payload = json.loads(raw_json)
    except ValueError as exc:
        raise SystemExit(f"error: embedded timeline JSON is invalid: {exc}") from exc

    # Split chrome (everything outside the embedded JSON blob) for UI & glossary checks.
    chrome = doc[: data_match.start(1)] + doc[data_match.end(1) :]

    for marker in REQUIRED_UI_MARKERS:
        if marker not in chrome:
            failures.append(f"missing required UI invariant marker: {marker}")
    for marker in FORBIDDEN_PAGING_MARKERS:
        if marker in chrome:
            failures.append(f"forbidden pagination marker present: {marker}")
    for term in REQUIRED_JA_GLOSSARY_MARKERS:
        if term not in chrome:
            failures.append(f"missing approved Japanese glossary term in UI chrome: {term}")
    for term in DEPRECATED_JA_TERMS:
        if term in chrome:
            failures.append(f"deprecated Japanese term found in UI chrome: {term}")

    js_match = re.search(
        r'<script id="timeline-data" type="application/json">.*?</script>\s*<script>(.*?)</script>',
        doc,
        re.DOTALL,
    )
    js_status = "skipped (--skip-node)"
    if not js_match:
        failures.append("missing inline application <script> block")
    elif not args.skip_node:
        ok, js_status = _check_js_syntax(js_match.group(1))
        if not ok:
            failures.append(f"JavaScript syntax check failed: {js_status}")

    findings = payload.get("findings") or []
    findings_ja = sum(
        1 for f in findings if isinstance(f.get("summary_ja"), str) and f["summary_ja"].strip()
    )
    finding_pct = (100.0 * findings_ja / len(findings)) if findings else 100.0
    if finding_pct < args.min_finding_coverage:
        failures.append(
            f"finding JA coverage {finding_pct:.1f}% ({findings_ja}/{len(findings)}) "
            f"< required {args.min_finding_coverage:.1f}%"
        )

    events = payload.get("events") or []
    prose_total = 0
    prose_ja = 0
    kunato_total = 0
    kunato_ja = 0
    deprecated_in_data = Counter()

    for ev in events:
        side = ev.get("side")
        cat = ev.get("category")
        has_ja = isinstance(ev.get("lines_ja"), list) and any(
            isinstance(x, str) and x.strip() for x in ev["lines_ja"]
        )
        if side == "artex" and cat in PROSE_ARTEX_CATEGORIES:
            prose_total += 1
            if has_ja:
                prose_ja += 1
        elif side == "kunato":
            kunato_total += 1
            if has_ja:
                kunato_ja += 1
                for line in ev["lines_ja"]:
                    for bad in DEPRECATED_JA_TERMS:
                        if bad in str(line):
                            deprecated_in_data[bad] += 1

    for bad, count in deprecated_in_data.items():
        failures.append(
            f"deprecated Japanese term '{bad}' found {count} time(s) in Kunato lines_ja"
        )

    prose_pct = (100.0 * prose_ja / prose_total) if prose_total else 100.0
    kunato_pct = (100.0 * kunato_ja / kunato_total) if kunato_total else 100.0
    if prose_pct < args.min_prose_coverage:
        failures.append(
            f"ARTEX prose JA coverage {prose_pct:.1f}% ({prose_ja}/{prose_total}) "
            f"< required {args.min_prose_coverage:.1f}%"
        )
    if kunato_pct < args.min_kunato_coverage:
        failures.append(
            f"Kunato JA coverage {kunato_pct:.1f}% ({kunato_ja}/{kunato_total}) "
            f"< required {args.min_kunato_coverage:.1f}%"
        )

    meta = payload.get("meta") or {}
    size_kb = html_path.stat().st_size / 1024.0
    print(f"file: {html_path} ({size_kb:.1f} KiB)")
    print(
        f"run: {meta.get('run_id', '?')} | fixture: {meta.get('fixture', '?')} | "
        f"events: {len(events)} | findings: {len(findings)}"
    )
    print(f"js_syntax: {js_status}")
    print(f"findings_ja: {findings_ja}/{len(findings)} ({finding_pct:.1f}%)")
    print(f"artex_prose_ja: {prose_ja}/{prose_total} ({prose_pct:.1f}%)")
    print(f"kunato_ja: {kunato_ja}/{kunato_total} ({kunato_pct:.1f}%)")

    if failures:
        print("RESULT: FAIL", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
