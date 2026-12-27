#!/usr/bin/env python3
"""Negative and positive cases for scripts/check-rules-policy.py."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check-rules-policy.py"
ALLOWLIST = ROOT / ".github" / "rules-policy-allowlist"

BASE = """categories:
  - name: trusted-sources
    enabled: false
    action: ALLOW
    rules:
      - name: internal
        match: { source_ip: 127.0.0.1/32 }
"""


def run(text: str, allowlist: str | None = None) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "rules.yaml"
        path.write_text(text, encoding="utf-8")
        allowlist_path = ALLOWLIST
        if allowlist is not None:
            allowlist_path = Path(directory) / "allowlist"
            allowlist_path.write_text(allowlist, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--allowlist", str(allowlist_path), str(path)],
            capture_output=True,
            text=True,
            check=False,
        )


def main() -> int:
    failures: list[str] = []

    result = run(BASE)
    if result.returncode != 0:
        failures.append(f"the reviewed baseline must pass: {result.stderr}")

    cases = {
        "an enabled ALLOW category is rejected": (
            BASE.replace("enabled: false", "enabled: true"),
            "must stay disabled",
        ),
        "a rule-level ALLOW is rejected": (
            BASE.replace(
                "      - name: internal\n        match: { source_ip: 127.0.0.1/32 }\n",
                "      - name: internal\n        match: { source_ip: 127.0.0.1/32 }\n"
                "      - name: probe\n        action: ALLOW\n"
                "        match: { headers: { X-Probe: allow } }\n",
            ),
            "rule-level ALLOW is never permitted",
        ),
        "an unreviewed ALLOW category is rejected": (
            BASE.replace("trusted-sources", "new-allow"),
            "uses ALLOW without a reviewed entry",
        ),
        "flow-style entries are rejected": (
            "categories:\n  - { name: trusted-sources, enabled: false, action: ALLOW }\n",
            "unrecognised rule-file structure",
        ),
        "an indentless ALLOW category is rejected": (
            "categories:\n"
            "- name: trusted-sources\n"
            "  enabled: true\n"
            "  action: ALLOW\n"
            "  rules:\n"
            "    - name: internal\n"
            "      match: { source_ip: 127.0.0.1/32 }\n",
            "indentless sequence entries",
        ),
        "a quoted category action is rejected": (
            BASE.replace("    action: ALLOW", '    "action": ALLOW'),
            "unrecognised rule-file structure",
        ),
        "a quoted rule action is rejected": (
            BASE.replace(
                "      - name: internal\n",
                '      - name: internal\n        "action": ALLOW\n',
            ),
            "unrecognised rule-file structure",
        ),
        "an explicit category action is rejected": (
            BASE.replace("    action: ALLOW", "    ? action\n    : ALLOW"),
            "unrecognised rule-file structure",
        ),
        "a non-canonical category indent is rejected": (
            "categories:\n"
            "   - name: trusted-sources\n"
            "     enabled: true\n"
            "     action: ALLOW\n",
            "unrecognised rule-file structure",
        ),
        "a tab after the sequence indicator is rejected": (
            BASE.replace("  - name: trusted-sources", "  -\tname: trusted-sources"),
            "unrecognised rule-file structure",
        ),
        "a bare sequence indicator is rejected": (
            "categories:\n"
            "  -\n"
            "    name: trusted-sources\n"
            "    enabled: true\n"
            "    action: ALLOW\n",
            "unrecognised rule-file structure",
        ),
        "a nested category name scalar is rejected": (
            "categories:\n"
            "  - name:\n"
            "      trusted-sources\n"
            "    enabled: true\n"
            "    action: ALLOW\n",
            "unrecognised rule-file structure",
        ),
        "an enabled-first category entry is rejected": (
            "categories:\n"
            "  - enabled: true\n"
            "    name: trusted-sources\n"
            "    action: ALLOW\n",
            "unrecognised rule-file structure",
        ),
        "a uniformly deeper categories block is rejected": (
            "categories:\n"
            "       - name: trusted-sources\n"
            "         enabled: true\n"
            "         action: ALLOW\n",
            "unrecognised rule-file structure",
        ),
        "a multi-line quoted scalar cannot hide a column-0 line": (
            "categories:\n"
            "  - name: trusted-sources\n"
            '    description: "quarantined notes\n'
            "categories: see the advisory\n"
            '"\n'
            "    enabled: true\n"
            "    action: ALLOW\n",
            "spans lines and continues at column 0",
        ),
        "a multi-line flow collection cannot hide a column-0 line": (
            "categories:\n"
            "  - name: trusted-sources\n"
            "    enabled: true\n"
            "    action: ALLOW\n"
            "    rules:\n"
            "      - name: internal\n"
            "        match: { source_ip: [\n"
            "127.0.0.1/32] }\n",
            "spans lines and continues at column 0",
        ),
        "a column-0 line that only closes a quoted scalar is rejected": (
            "categories:\n"
            "  - name: trusted-sources\n"
            '    description: "quarantined notes\n'
            '"\n'
            "    enabled: true\n"
            "    action: ALLOW\n",
            "spans lines and continues at column 0",
        ),
        "an unterminated quoted scalar is rejected": (
            'categories:\n  - name: trusted-sources\n    description: "notes\n',
            "is not closed",
        ),
        "a U+001F control character cannot hide an enabled ALLOW category": (
            "categories:\n"
            "  - name: ok\n"
            "    action: LOG\n"
            "    rules:\n"
            "      - name: r1\n"
            "        description: 'a\n"
            "\x1f'\n"
            "  - name: rogue\n"
            "    enabled: true\n"
            "    action: ALLOW\n"
            "    rules:\n"
            "      - name: bypass\n"
            "        match: { path: ^/ }\n",
            "control character",
        ),
        "a plain-scalar apostrophe cannot desync quotes to hide a trailing ALLOW": (
            "categories:\n"
            "  - name: ok\n"
            "    action: LOG\n"
            "    rules:\n"
            "      - name: r1\n"
            "        description: operator's note\n"
            "        match: { path: ^/a }\n"
            "      - name: r2\n"
            "        description: 'carry\n"
            '"sandbox": { mode: auto }\'\n'
            "  - name: rogue\n"
            "    enabled: true\n"
            "    action: ALLOW\n"
            "    rules:\n"
            "      - name: bypass\n"
            "        description: can't see this\n"
            "        match: { path: ^/ }\n",
            "multi-line",
        ),
        "a multi-line quoted scalar inside categories is rejected even without col-0": (
            "categories:\n"
            "  - name: ok\n"
            "    action: LOG\n"
            "    rules:\n"
            "      - name: r1\n"
            "        description: 'line1\n"
            "          line2'\n",
            "multi-line",
        ),
        "a managed BLOCK rule with a 2xx response status is rejected": (
            "categories:\n"
            "  - name: fake-block\n"
            "    action: BLOCK\n"
            "    response: { status: 200, body: ok }\n"
            "    rules:\n"
            "      - name: r1\n"
            "        match: { path: ^/a }\n",
            "response status",
        ),
    }

    separators = {
        "a U+2028 line break is rejected": "\u2028",
        "a U+2029 line break is rejected": "\u2029",
        "a U+0085 line break is rejected": "\u0085",
        "a vertical tab is rejected": "\x0b",
        "a form feed is rejected": "\x0c",
        "a no-break space is rejected": "\u00a0",
        "a U+2003 em space is rejected": "\u2003",
    }
    for label, separator in separators.items():
        cases[label] = (
            "categories:\n"
            "  - name: ok\n"
            "    action: LOG\n"
            "    rules: []\n"
            f"  # note{separator}categories:\n"
            "  - name: rogue\n"
            "    enabled: true\n"
            "    action: ALLOW\n"
            "    rules: []\n",
            "Unicode line break or whitespace",
        )
    cases["a bare carriage return is rejected"] = (
        "categories:\r  - name: trusted-sources\r",
        "bare carriage return",
    )

    for label, (text, expected) in cases.items():
        result = run(text)
        if result.returncode == 0:
            failures.append(f"{label}: accepted")
        elif expected not in result.stderr:
            failures.append(f"{label}: unexpected output: {result.stderr}")

    rule_allow = BASE.replace(
        "      - name: internal\n",
        "      - name: internal\n        action: ALLOW\n",
    )
    result = run(rule_allow)
    if result.returncode == 0:
        failures.append("a rule-level ALLOW must be rejected even for an allowlisted category")
    elif "rule-level ALLOW is never permitted" not in result.stderr:
        failures.append(f"a rule-level ALLOW: unexpected output: {result.stderr}")

    result = run(BASE, allowlist="rule trusted-sources/internal\n")
    if result.returncode == 0:
        failures.append("a rule allowlist entry must be rejected")
    elif "expected `category NAME`" not in result.stderr:
        failures.append(f"a rule allowlist entry: unexpected output: {result.stderr}")

    positives = {
        "a quoted scalar value passes": BASE.replace(
            "    rules:", '    description: "operator notes: quoted value"\n    rules:'
        ),
        "an action-like description value passes": BASE.replace(
            "    rules:", '    description: "notes about action: ALLOW"\n    rules:'
        ),
        "CRLF line endings pass": BASE.replace("\n", "\r\n"),
        "a non-ASCII comment passes": BASE.replace(
            "categories:\n", "categories:\n  # café\n"
        ),
        "a flow mapping with a quoted header name passes": BASE.replace(
            "match: { source_ip: 127.0.0.1/32 }",
            'match: { headers: { "X-Probe": allow } }',
        ),
        "a block match mapping passes": BASE.replace(
            "        match: { source_ip: 127.0.0.1/32 }",
            "        match:\n          source_ip: 127.0.0.1/32",
        ),
        "a block header map passes": BASE.replace(
            "        match: { source_ip: 127.0.0.1/32 }",
            "        match:\n          headers:\n            X-Probe: allow",
        ),
    }
    for label, text in positives.items():
        result = run(text)
        if result.returncode != 0:
            failures.append(f"{label}: rejected: {result.stderr}")

    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("rules policy self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
