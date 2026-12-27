#!/usr/bin/env python3
"""Enforce monotonic, bounded changes to dist/rules.yaml in automated CVE runs.

The unattended daily-CVE workflow feeds untrusted CVE text to an LLM agent and
signs the resulting managed rule set without human review. While
``check-rules-policy.py`` forbids enabled ALLOWs and ``blackbox-test.sh`` tests
the request corpus, neither prevents deleting/disabling/weakening unexercised
rules (including response-phase categories) or adding an overly broad catch-all
BLOCK rule.

This gate compares ``HEAD:dist/rules.yaml`` against the candidate
``dist/rules.yaml`` and rejects:

1. Deleting, renaming, or disabling any existing category or existing rule.
2. Weakening any existing category or rule action (``BLOCK`` -> ``LOG``).
3. Modifying existing ``phase: response`` categories or rules (not exercised by
   the request-only blackbox suite).
4. Adding or editing a BLOCK rule whose matcher is an unconstrained catch-all
   path pattern (such as ``.*``, ``^/``, ``.+``) without payload/header/cookie
   or other discriminating matchers.
5. Exceeding the per-run added/modified rule cap (default 50).

Usage:
    scripts/check-rules-monotonic.py [--head FILE] [--max-changes N] [FILE]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

CATEGORY_ENTRY_RE = re.compile(r"^  - name: (\S.*?)\s*$")
CATEGORY_KEY_RE = re.compile(
    r"^    (enabled|action|phase|threshold|description|response): (\S.*?)\s*$"
)
RULE_ENTRY_RE = re.compile(r"^      - name: (\S.*?)\s*$")
RULE_KEY_RE = re.compile(
    r"^        (enabled|action|match|description|response|limit):(?: (\S.*?))?\s*$"
)
MATCH_KEY_RE = re.compile(
    r"^          (path|method|source_ip|in|regex|status|headers|cookies|response_headers): "
    r"(\S.*?)\s*$"
)
MATCH_MAP_RE = re.compile(r"^          (headers|cookies|response_headers):\s*$")

CATCH_ALL_PATH_RE = re.compile(
    r"""^['"]?(?:\^/?(?:\.\*|\.\+|\(\?:.*\)\*)?|\.\*|\.\+|/|/\.?\*)['"]?$"""
)


def strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if quote is not None:
            if ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


@dataclass
class RuleInfo:
    name: str
    enabled: bool = True
    action: str | None = None
    raw_lines: list[str] = field(default_factory=list)
    match_keys: dict[str, str] = field(default_factory=dict)


@dataclass
class CategoryInfo:
    name: str
    enabled: bool = True
    action: str | None = None
    phase: str = "request"
    rules: dict[str, RuleInfo] = field(default_factory=dict)
    raw_lines: list[str] = field(default_factory=list)


def parse_flow_match_keys(flow: str) -> dict[str, str]:
    """Extract top-level keys from a single-line flow mapping like `{ path: ^/, regex: foo }`."""
    inner = flow.strip()
    if not (inner.startswith("{") and inner.endswith("}")):
        return {}
    inner = inner[1:-1]
    result: dict[str, str] = {}
    depth = 0
    quote: str | None = None
    start = 0
    parts: list[str] = []
    index = 0
    while index < len(inner):
        ch = inner[index]
        if quote == '"':
            if ch == "\\":
                index += 2
                continue
            if ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if index + 1 < len(inner) and inner[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
            elif ch in ("{", "["):
                depth += 1
            elif ch in ("}", "]") and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(inner[start:index])
                start = index + 1
        index += 1
    parts.append(inner[start:])
    for part in parts:
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        result[k.strip()] = v.strip()
    return result


def parse_rules_yaml(text: str) -> dict[str, CategoryInfo]:
    categories: dict[str, CategoryInfo] = {}
    current_cat: CategoryInfo | None = None
    current_rule: RuleInfo | None = None
    in_categories = False

    for raw in text.splitlines():
        line = strip_comment(raw).rstrip()
        if not line.strip():
            continue
        if not in_categories:
            if line == "categories:":
                in_categories = True
            continue
        if not line[0].isspace():
            break

        m = CATEGORY_ENTRY_RE.match(line)
        if m:
            name = scalar(m.group(1))
            current_cat = CategoryInfo(name=name, raw_lines=[line])
            categories[name] = current_cat
            current_rule = None
            continue
        if current_cat is None:
            continue
        current_cat.raw_lines.append(line)

        m = CATEGORY_KEY_RE.match(line)
        if m:
            key, val = m.group(1), scalar(m.group(2))
            if key == "enabled":
                current_cat.enabled = val.lower() == "true"
            elif key == "action":
                current_cat.action = val.upper()
            elif key == "phase":
                current_cat.phase = val.lower()
            continue

        m = RULE_ENTRY_RE.match(line)
        if m:
            rname = scalar(m.group(1))
            current_rule = RuleInfo(name=rname, raw_lines=[line])
            current_cat.rules[rname] = current_rule
            continue

        if current_rule is None:
            continue
        current_rule.raw_lines.append(line)

        m = RULE_KEY_RE.match(line)
        if m:
            key, val = m.group(1), m.group(2)
            if key == "enabled" and val is not None:
                current_rule.enabled = scalar(val).lower() == "true"
            elif key == "action" and val is not None:
                current_rule.action = scalar(val).upper()
            elif key == "match" and val is not None:
                current_rule.match_keys.update(parse_flow_match_keys(val))
            continue

        m = MATCH_KEY_RE.match(line)
        if m:
            current_rule.match_keys[m.group(1)] = m.group(2).strip()
            continue
        m = MATCH_MAP_RE.match(line)
        if m:
            current_rule.match_keys[m.group(1)] = "<map>"

    return categories


def is_catch_all_block(category: CategoryInfo, rule: RuleInfo) -> bool:
    effective = rule.action or category.action
    if effective != "BLOCK" or not category.enabled or not rule.enabled:
        return False
    keys = set(rule.match_keys.keys())
    if not keys:
        return True
    # Only a path (or path + method) matcher with a trivial catch-all path pattern
    # would block virtually all traffic on auto-updating installs.
    discriminating = keys - {"path", "method"}
    if discriminating:
        return False
    path_val = rule.match_keys.get("path")
    if path_val is None:
        return True
    return bool(CATCH_ALL_PATH_RE.match(path_val.strip()))


def check_monotonic(base_text: str, candidate_text: str, max_changes: int = 50) -> list[str]:
    base = parse_rules_yaml(base_text)
    cand = parse_rules_yaml(candidate_text)
    problems: list[str] = []
    changed_rules = 0

    for cname, bcat in base.items():
        if cname not in cand:
            problems.append(f"existing category `{cname}` was deleted or renamed")
            continue
        ccat = cand[cname]
        if bcat.enabled and not ccat.enabled:
            problems.append(f"existing category `{cname}` was disabled")
        if bcat.action == "BLOCK" and ccat.action != "BLOCK":
            problems.append(
                f"existing category `{cname}` action weakened from BLOCK to {ccat.action}"
            )
        if bcat.phase != ccat.phase:
            problems.append(
                f"existing category `{cname}` phase changed from {bcat.phase} to {ccat.phase}"
            )
        if bcat.phase == "response" and bcat.raw_lines != ccat.raw_lines:
            problems.append(
                f"existing response-phase category `{cname}` was modified in an automated run"
            )

        for rname, brule in bcat.rules.items():
            if rname not in ccat.rules:
                problems.append(f"existing rule `{cname}/{rname}` was deleted or renamed")
                continue
            crule = ccat.rules[rname]
            if brule.enabled and not crule.enabled:
                problems.append(f"existing rule `{cname}/{rname}` was disabled")
            b_eff = brule.action or bcat.action
            c_eff = crule.action or ccat.action
            if b_eff == "BLOCK" and c_eff != "BLOCK":
                problems.append(
                    f"existing rule `{cname}/{rname}` action weakened from BLOCK to {c_eff}"
                )
            if brule.raw_lines != crule.raw_lines:
                changed_rules += 1
                if is_catch_all_block(ccat, crule):
                    problems.append(
                        f"modified rule `{cname}/{rname}` has an unconstrained catch-all BLOCK matcher"
                    )

    for cname, ccat in cand.items():
        bcat = base.get(cname)
        if bcat is None and ccat.phase == "response":
            problems.append(
                f"new response-phase category `{cname}` is not permitted in an automated run"
            )
        for rname, crule in ccat.rules.items():
            if bcat is None or rname not in bcat.rules:
                changed_rules += 1
                if is_catch_all_block(ccat, crule):
                    problems.append(
                        f"new rule `{cname}/{rname}` has an unconstrained catch-all BLOCK matcher"
                    )

    if changed_rules > max_changes:
        problems.append(
            f"automated run changed {changed_rules} rules (maximum allowed: {max_changes})"
        )

    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--head",
        type=Path,
        help="base rules file (default: git show HEAD:<FILE>)",
    )
    parser.add_argument(
        "--max-changes",
        type=int,
        default=50,
        help="maximum added/modified rules per automated run (default: 50)",
    )
    parser.add_argument(
        "file",
        nargs="?",
        type=Path,
        default=Path("dist/rules.yaml"),
    )
    args = parser.parse_args()

    try:
        candidate_text = args.file.read_text(encoding="utf-8")
        if args.head is not None:
            base_text = args.head.read_text(encoding="utf-8")
        else:
            base_text = subprocess.check_output(
                ["git", "show", f"HEAD:{args.file}"],
                text=True,
            )
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"rules monotonic check failed: {error}", file=sys.stderr)
        return 1

    problems = check_monotonic(base_text, candidate_text, max_changes=args.max_changes)
    if problems:
        for problem in problems:
            print(f"rules monotonic check failed: {problem}", file=sys.stderr)
        return 1

    print("rules monotonic check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
