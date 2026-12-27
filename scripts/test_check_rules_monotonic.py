#!/usr/bin/env python3
"""Regression cases for scripts/check-rules-monotonic.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-rules-monotonic.py"

BASE = r"""categories:
  - name: sqli
    action: BLOCK
    rules:
      - name: union-select
        match: { regex: '(?i)union\s+select', in: [query, body] }
  - name: response-leaks
    phase: response
    action: BLOCK
    rules:
      - name: private-key
        match: { regex: 'BEGIN RSA PRIVATE KEY', in: [response_body] }
"""


def run(base: str, candidate: str, max_changes: int = 50) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        base_path = root / "base.yaml"
        cand_path = root / "cand.yaml"
        base_path.write_text(base, encoding="utf-8")
        cand_path.write_text(candidate, encoding="utf-8")
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--head",
                str(base_path),
                "--max-changes",
                str(max_changes),
                str(cand_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )


def main() -> int:
    failures: list[str] = []

    positives = {
        "unchanged passes": BASE,
        "adding a specific CVE rule passes": BASE.replace(
            r"        match: { regex: '(?i)union\s+select', in: [query, body] }" + "\n",
            r"        match: { regex: '(?i)union\s+select', in: [query, body] }" + "\n"
            "      - name: cve-2026-99999\n"
            "        match: { path: '^/api/export$', regex: '(?i)evil_payload', in: [query] }\n",
        ),
    }
    for label, cand in positives.items():
        res = run(BASE, cand)
        if res.returncode != 0:
            failures.append(f"{label}: rejected: {res.stderr}")

    negatives = {
        "deleting a rule fails": (
            BASE.replace(
                "      - name: union-select\n"
                r"        match: { regex: '(?i)union\s+select', in: [query, body] }"
                + "\n",
                "",
            ),
            "was deleted or renamed",
        ),
        "disabling a category fails": (
            BASE.replace("  - name: sqli\n", "  - name: sqli\n    enabled: false\n"),
            "was disabled",
        ),
        "weakening BLOCK to LOG fails": (
            BASE.replace("  - name: sqli\n    action: BLOCK\n", "  - name: sqli\n    action: LOG\n"),
            "weakened from BLOCK",
        ),
        "modifying a response-phase category fails": (
            BASE.replace("BEGIN RSA PRIVATE KEY", "BEGIN PRIVATE KEY"),
            "response-phase category",
        ),
        "adding an unconstrained catch-all BLOCK rule fails": (
            BASE.replace(
                r"        match: { regex: '(?i)union\s+select', in: [query, body] }" + "\n",
                r"        match: { regex: '(?i)union\s+select', in: [query, body] }" + "\n"
                "      - name: nuke-site\n"
                "        match: { path: '^/' }\n",
            ),
            "catch-all BLOCK",
        ),
    }
    for label, (cand, expected) in negatives.items():
        res = run(BASE, cand)
        if res.returncode == 0:
            failures.append(f"{label}: accepted")
        elif expected not in res.stderr:
            failures.append(f"{label}: unexpected stderr: {res.stderr}")

    # Exceeding max-changes cap fails.
    many = BASE + "  - name: extra\n    action: BLOCK\n    rules:\n" + "".join(
        f"      - name: r{i}\n        match: {{ regex: 'pat{i}', in: [query] }}\n"
        for i in range(6)
    )
    res = run(BASE, many, max_changes=5)
    if res.returncode == 0 or "maximum allowed" not in res.stderr:
        failures.append(f"max-changes cap failed: rc={res.returncode} stderr={res.stderr}")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("rules monotonic self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
