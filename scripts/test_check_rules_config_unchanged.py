#!/usr/bin/env python3
"""Negative and positive cases for check-rules-config-unchanged.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-rules-config-unchanged.py"

BASE = """listen: 127.0.0.1:8080
sandbox: { mode: auto }

categories:
  - name: first
    action: LOG
    rules: []
  # a review note between categories
  - name: second
    action: BLOCK
    rules: []

console: { enabled: false }
"""


def run(base: str, current: str) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        base_path = root / "base.yaml"
        current_path = root / "current.yaml"
        base_path.write_text(base, encoding="utf-8")
        current_path.write_text(current, encoding="utf-8")
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--head",
                str(base_path),
                str(current_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )


def main() -> int:
    failures: list[str] = []

    positives = {
        "an unchanged file passes": BASE,
        "a categories edit passes": BASE.replace(
            "  - name: first\n    action: LOG\n", "  - name: first\n    action: BLOCK\n"
        ),
        "a categories comment edit passes": BASE.replace(
            "  # a review note between categories\n",
            "  # a rewritten review note\n",
        ),
        "a CRLF file passes": BASE.replace("\n", "\r\n"),
    }
    for label, current in positives.items():
        result = run(BASE, current)
        if result.returncode != 0:
            failures.append(f"{label}: rejected: {result.stderr}")

    negatives = {
        "a prefix configuration edit fails": (
            BASE.replace("sandbox: { mode: auto }", "sandbox: { mode: off }"),
            "configuration outside the categories block",
        ),
        "a suffix configuration edit fails": (
            BASE.replace("console: { enabled: false }", "console: { enabled: true }"),
            "configuration outside the categories block",
        ),
        "an appended top-level key fails": (
            BASE + "protection: { enabled: false }\n",
            "configuration outside the categories block",
        ),
        "an inserted top-level key fails": (
            BASE.replace(
                "console: { enabled: false }",
                "admin_access: { default: close }\nconsole: { enabled: false }",
            ),
            "configuration outside the categories block",
        ),
        "a digit-bearing top-level key fails": (
            BASE.replace(
                "console: { enabled: false }",
                "http3: { enabled: true }\nconsole: { enabled: false }",
            ),
            "configuration outside the categories block",
        ),
        "a missing categories block fails": (
            "listen: 127.0.0.1:8080\n",
            "no top-level categories block",
        ),
        "a categories block without a trailing key fails": (
            BASE.split("console:")[0],
            "not followed by a top-level key",
        ),
        "a column-0 quoted key inside categories fails": (
            BASE.replace(
                "  # a review note between categories\n",
                '"admin_access": { default: close }\n',
            ),
            "unexpected column-0 line inside categories",
        ),
    }
    for label, (current, expected) in negatives.items():
        result = run(BASE, current)
        if result.returncode == 0:
            failures.append(f"{label}: accepted")
        elif expected not in result.stderr:
            failures.append(f"{label}: unexpected output: {result.stderr}")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("rules config self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
