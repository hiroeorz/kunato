#!/usr/bin/env python3
"""Validate and merge indexed Japanese translation batches into translations_ja.json."""

import argparse
import json
from pathlib import Path
import re
import sys


DEPRECATED_JA_TERMS = (
    "重力スロットル",
    "擬似オラクル",
    "シャドウ現実",
    "追跡ホップ",
    "囮",
)
BATCH_INPUT_RE = re.compile(r"^batch_(\d+)\.json$")


def _load_json_dict(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: failed to parse {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"error: {path} must be a JSON object")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate batch_XX.json + batch_XX_ja.json pairs and merge them into "
            "a single {english: japanese} map for scripts/security-lab.sh watch --ja-translations."
        )
    )
    parser.add_argument(
        "--in-dir",
        required=True,
        type=Path,
        help="Directory containing batch_XX.json and batch_XX_ja.json files",
    )
    parser.add_argument(
        "--out",
        required=True,
        type=Path,
        help="Destination path for merged translations_ja.json",
    )
    parser.add_argument(
        "--base",
        type=Path,
        default=None,
        help="Optional base translations_ja.json to merge newly translated entries into",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any batch file, key, or translation is missing or uses deprecated terms",
    )
    args = parser.parse_args()

    in_dir = args.in_dir.expanduser().resolve()
    if not in_dir.is_dir():
        raise SystemExit(f"error: input directory not found: {in_dir}")

    merged: dict[str, str] = {}
    if args.base is not None:
        base_data = _load_json_dict(args.base.expanduser().resolve())
        if isinstance(base_data.get("texts"), dict):
            base_data = base_data["texts"]
        for k, v in base_data.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                merged[k] = v.strip()

    batch_inputs = sorted(
        p for p in in_dir.iterdir() if p.is_file() and BATCH_INPUT_RE.match(p.name)
    )
    if not batch_inputs and not merged:
        raise SystemExit(f"error: no batch_XX.json files found in {in_dir}")

    errors: list[str] = []
    warnings: list[str] = []
    added = 0
    deprecated_hits = 0

    for src_path in batch_inputs:
        m = BATCH_INPUT_RE.match(src_path.name)
        assert m is not None
        ja_path = in_dir / f"batch_{m.group(1)}_ja.json"
        if not ja_path.is_file():
            errors.append(f"missing translated file: {ja_path.name}")
            continue
        src_map = _load_json_dict(src_path)
        ja_map = _load_json_dict(ja_path)

        src_keys = set(src_map.keys())
        ja_keys = set(ja_map.keys())
        missing = sorted(src_keys - ja_keys, key=lambda x: (len(x), x))
        extra = sorted(ja_keys - src_keys, key=lambda x: (len(x), x))
        if missing:
            errors.append(
                f"{ja_path.name}: missing {len(missing)} key(s): {missing[:10]}"
            )
        if extra:
            warnings.append(
                f"{ja_path.name}: ignoring {len(extra)} unexpected key(s): {extra[:10]}"
            )

        for key in sorted(src_keys & ja_keys, key=lambda x: (len(x), x)):
            en_text = src_map[key]
            ja_text = ja_map[key]
            if not isinstance(en_text, str) or not isinstance(ja_text, str):
                errors.append(f"{ja_path.name}[{key}]: non-string value")
                continue
            ja_clean = ja_text.strip()
            if not ja_clean:
                errors.append(f"{ja_path.name}[{key}]: empty translation")
                continue
            for bad in DEPRECATED_JA_TERMS:
                if bad in ja_clean:
                    deprecated_hits += 1
                    warnings.append(
                        f"{ja_path.name}[{key}]: contains deprecated term '{bad}'"
                    )
            merged[en_text] = ja_clean
            added += 1

    out_path = args.out.expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print(
        f"merged {added} translated entries across {len(batch_inputs)} batch(es) "
        f"-> {len(merged)} total entries in {out_path}"
    )
    for w in warnings[:20]:
        print(f"WARNING: {w}", file=sys.stderr)
    if len(warnings) > 20:
        print(f"WARNING: ... and {len(warnings) - 20} more warning(s)", file=sys.stderr)
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)

    if errors or (args.strict and deprecated_hits > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
