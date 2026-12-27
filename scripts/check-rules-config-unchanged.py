#!/usr/bin/env python3
"""Reject changes outside the categories block of rules.example.yaml.

The daily CVE agent may edit the managed categories. Every other line in the
file is runtime configuration, and ``dist/rules.yaml`` is generated from the
categories block only. An edit such as ``sandbox: { mode: off }`` or
``protection.enabled: false`` would therefore reach ``main`` without changing
the signed rule set, so this gate requires the text before ``categories:`` and
from the next top-level key to stay byte-identical to the base revision.

Usage:
    scripts/check-rules-config-unchanged.py [--head FILE] [FILE]

``--head`` supplies the base file (default: ``git show HEAD:<FILE>``).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

TOP_LEVEL_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*:")


def outside_categories(text: str) -> str:
    """Return the file with the categories block removed.

    The boundary mirrors ``scripts/update-dist-rules.sh``: the block starts at
    the top-level ``categories:`` line and ends at the next lower-case
    top-level key (digits included, so ``http3:`` ends it too). A column-0 comment is part of the block, as it is for the
    generator.
    """
    lines = text.splitlines(keepends=True)
    start = None
    for index, line in enumerate(lines):
        if line.rstrip("\r\n") == "categories:":
            start = index
            break
    if start is None:
        raise ValueError("no top-level categories block")
    end = None
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if TOP_LEVEL_KEY_RE.match(line):
            end = index
            break
        if line and not line[0].isspace() and not line.startswith("#"):
            raise ValueError(
                f"line {index + 1}: unexpected column-0 line inside categories: {line.rstrip()!r}"
            )
    if end is None:
        raise ValueError("the categories block is not followed by a top-level key")
    return "".join(lines[:start]) + "".join(lines[end:])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--head",
        type=Path,
        help="base revision file (default: git show HEAD:<FILE>)",
    )
    parser.add_argument(
        "file",
        nargs="?",
        type=Path,
        default=Path("rules.example.yaml"),
    )
    args = parser.parse_args()

    try:
        current = args.file.read_text(encoding="utf-8")
        if args.head is not None:
            base = args.head.read_text(encoding="utf-8")
        else:
            base = subprocess.check_output(
                ["git", "show", f"HEAD:{args.file}"],
                text=True,
            )
        if outside_categories(base) != outside_categories(current):
            print(
                f"rules config check failed: {args.file} changed configuration "
                "outside the categories block",
                file=sys.stderr,
            )
            return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"rules config check failed: {error}", file=sys.stderr)
        return 1

    print("rules config check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
