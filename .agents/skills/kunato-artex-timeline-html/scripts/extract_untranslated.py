#!/usr/bin/env python3
"""Extract untranslated findings and ARTEX prose from an ARTEX run into indexed batch files."""

import argparse
import json
import math
from pathlib import Path
import re
import sys


PROSE_ARTEX_CATEGORIES = frozenset(
    {"finding", "planner", "result", "text", "think", "error"}
)
HTTP_REQUEST_LINE_RE = re.compile(
    r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+"
)
KV_ONLY_LINE_RE = re.compile(r"^(?:[a-z][a-z0-9_.-]*=\S+\s*)+$")


def _resolve_repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "lab" / "artex_html.py").is_file():
            return parent
    raise SystemExit("error: could not locate repository root containing lab/artex_html.py")


def _load_existing(path: Path | None) -> dict[str, str]:
    if path is None:
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("texts"), dict):
        raw = raw["texts"]
    if not isinstance(raw, dict):
        raise SystemExit(f"error: {path} must contain a JSON object")
    return {
        str(k): str(v).strip()
        for k, v in raw.items()
        if isinstance(k, str) and isinstance(v, str) and v.strip()
    }


def _needs_prose_translation(line: str) -> bool:
    text = line.strip()
    if not text:
        return False
    if not re.search(r"[A-Za-z]{2,}", text):
        return False
    if HTTP_REQUEST_LINE_RE.match(text):
        return False
    if KV_ONLY_LINE_RE.match(text):
        return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Extract untranslated ARTEX finding summaries and prose lines into "
            "indexed JSON batches for parallel Japanese translation."
        )
    )
    parser.add_argument(
        "--run",
        required=True,
        type=Path,
        help="Path to the ARTEX run directory (e.g. target/security-lab/<run-id>)",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        type=Path,
        help="Scratch output directory for batch_XX.json files and manifest.json",
    )
    parser.add_argument(
        "--batches",
        type=int,
        default=8,
        help="Target number of parallel translation batches (default: 8)",
    )
    parser.add_argument(
        "--max-per-batch",
        type=int,
        default=180,
        help="Maximum unique strings per batch file (default: 180)",
    )
    parser.add_argument(
        "--existing",
        type=Path,
        default=None,
        help="Optional existing translations_ja.json to skip already-translated entries",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Match scripts/security-lab.sh watch --verbose (include noisy & skip ban coalescing)",
    )
    parser.add_argument(
        "--show-tool-results",
        action="store_true",
        help="Match scripts/security-lab.sh watch --show-tool-results",
    )
    args = parser.parse_args()

    if args.batches < 1:
        raise SystemExit("error: --batches must be >= 1")
    if args.max_per_batch < 1:
        raise SystemExit("error: --max-per-batch must be >= 1")

    repo_root = _resolve_repo_root()
    sys.path.insert(0, str(repo_root / "lab"))

    import artex_html  # noqa: PLC0415
    import artex_watch  # noqa: PLC0415

    run_path = args.run.expanduser().resolve()
    if not run_path.is_dir():
        raise SystemExit(f"error: run directory not found: {run_path}")

    existing = _load_existing(args.existing.expanduser().resolve() if args.existing else None)

    stats, _summary = artex_watch._init_stats_from_run(run_path, mode="replay")
    events = artex_watch._load_replay_events(
        run_path, stats, show_tool_results=args.show_tool_results
    )
    findings = artex_html._load_findings(run_path, translations_ja=existing)

    filtered = [ev for ev in events if args.verbose or not ev.is_noisy]
    if not args.verbose:
        serialized = artex_html._coalesce_events(filtered, translations_ja=existing)
    else:
        serialized = [
            artex_html._apply_ja_lines(
                {
                    "ts": ev.ts,
                    "clock": artex_watch.format_clock(ev.ts),
                    "side": ev.side,
                    "category": ev.category,
                    "badge": ev.badge,
                    "actor": ev.actor,
                    "lines": list(ev.lines),
                    "decoy": ev.is_decoy_highlight,
                    "thinking": ev.is_thinking,
                    "double": ev.category in artex_watch.DOUBLE_FRAME_CATEGORIES,
                },
                existing,
            )
            for ev in filtered
        ]

    seen_prose: set[str] = set()
    prose_items: list[str] = []
    findings_needing_tx = 0

    for f in findings:
        summary = f.get("summary", "")
        if summary and not f.get("summary_ja") and summary not in seen_prose:
            seen_prose.add(summary)
            prose_items.append(summary)
            findings_needing_tx += 1

    unmapped_kunato: list[str] = []
    seen_kunato: set[str] = set()
    artex_prose_needing_tx = 0

    for ev in serialized:
        lines = ev["lines"]
        lines_ja = ev.get("lines_ja")
        if ev["side"] == "artex" and ev["category"] in PROSE_ARTEX_CATEGORIES:
            for idx, line in enumerate(lines):
                translated = (
                    lines_ja[idx]
                    if isinstance(lines_ja, list) and idx < len(lines_ja)
                    else line
                )
                if translated != line:
                    continue
                if not _needs_prose_translation(line):
                    continue
                if line not in seen_prose:
                    seen_prose.add(line)
                    prose_items.append(line)
                    artex_prose_needing_tx += 1
        elif ev["side"] == "kunato" and not lines_ja:
            for line in lines:
                if _needs_prose_translation(line) and line not in seen_kunato:
                    seen_kunato.add(line)
                    unmapped_kunato.append(line)

    out_dir = args.out_dir.expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    for old_batch in out_dir.glob("batch_*.json"):
        old_batch.unlink()

    batch_files: list[str] = []
    if prose_items:
        num_batches = max(
            1,
            min(
                len(prose_items),
                max(args.batches, math.ceil(len(prose_items) / args.max_per_batch)),
            ),
        )
        chunk_size = math.ceil(len(prose_items) / num_batches)
        for batch_idx in range(num_batches):
            chunk = prose_items[batch_idx * chunk_size : (batch_idx + 1) * chunk_size]
            if not chunk:
                continue
            payload = {str(i): text for i, text in enumerate(chunk)}
            name = f"batch_{batch_idx:02d}.json"
            (out_dir / name).write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            batch_files.append(name)

    snap = stats.snapshot()
    manifest = {
        "run_id": snap["run_id"],
        "run_dir": str(run_path),
        "total_events": len(serialized),
        "total_findings": len(findings),
        "existing_entries_loaded": len(existing),
        "findings_needing_translation": findings_needing_tx,
        "artex_prose_needing_translation": artex_prose_needing_tx,
        "total_strings_extracted": len(prose_items),
        "batch_files": batch_files,
        "unmapped_kunato_lines": unmapped_kunato,
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    print(f"run_id: {snap['run_id']}")
    print(f"events: {len(serialized)} | findings: {len(findings)}")
    print(
        f"extracted: {len(prose_items)} unique strings "
        f"(findings={findings_needing_tx}, artex_prose={artex_prose_needing_tx}) "
        f"-> {len(batch_files)} batch file(s) in {out_dir}"
    )
    if unmapped_kunato:
        print(f"WARNING: {len(unmapped_kunato)} unmapped Kunato summary line(s):")
        for sample in unmapped_kunato[:20]:
            print(f"  - {sample}")
        print(
            "Consider adding permanent rule-based translations in "
            "lab/artex_html.py::_translate_structured_line_ja()."
        )
    else:
        print("unmapped_kunato: 0 (all Kunato events have rule-based JA translations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
