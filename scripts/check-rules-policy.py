#!/usr/bin/env python3
"""Reject unreviewed ALLOW actions in the published rule set.

The daily CVE workflow lets an LLM agent edit ``rules.example.yaml`` from
untrusted advisory text. The signed artifact is generated from that file, so an
enabled ALLOW category (or a rule-level ALLOW action) would become a signed
bypass for the bundled rules. This gate runs in the signing job before
``minisign`` and in the read-only verification job.

The rule file uses a deliberately small YAML subset. The parser below accepts
only the canonical block style used by ``rules.example.yaml``; a flow mapping,
a quoted or explicit mapping key, an indentless sequence entry, an unusual
indentation, or a value that continues onto a later line is rejected instead of
guessed. The config parser accepts those spellings, so silently skipping one
would let an ALLOW escape the gate. That keeps the gate from being bypassed by a
spelling the strict scanner does not understand.

Usage:
    scripts/check-rules-policy.py [--allowlist FILE] FILE [FILE ...]

Entries in the allowlist:

    # comments are ignored
    category trusted-sources

An allowlisted ALLOW category is permitted only while it is disabled. A
rule-level ALLOW action is never permitted, and the allowlist has no rule
form.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ALLOWED_ACTIONS = {"BLOCK", "ALLOW", "LOG"}
TOP_LEVEL_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*:")

# Characters that Python's ``str.splitlines()`` or ``str.strip()`` treat as a
# line break or whitespace while the runtime parser (src/yaml, LF/CRLF and
# ASCII space only) treats them as content. A single such character moves a
# category entry across the scanner's line model, so the gate rejects the file
# instead of guessing which lines belong to the categories block.
NONCANONICAL_WHITESPACE = frozenset(
    "\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029\u00a0\u1680"
    + "".join(chr(code_point) for code_point in range(0x2000, 0x200B))
    + "\u202f\u205f\u3000"
)

# Positive structural allowlist over the `categories:` block. The gate accepts
# exactly the canonical block style the managed rule set is generated in and
# rejects every other line shape instead of skipping it. The config parser is
# more permissive (tabs after the `-` indicator, deeper indentation, a bare `-`,
# a nested name scalar, quoted keys, flow collections), so a line this scanner
# does not positively recognise could otherwise carry an enabled ALLOW past the
# gate. Extending the rule-file schema requires extending these patterns.
CATEGORY_ENTRY_RE = re.compile(r"^  - name: (\S.*?)\s*$")
RULE_ENTRY_RE = re.compile(r"^      - name: (\S.*?)\s*$")
CATEGORY_KEY_RE = re.compile(
    r"^    (enabled|action|phase|threshold|description|response): (\S.*?)\s*$"
)
CATEGORY_RULES_RE = re.compile(r"^    rules:\s*$")
RULE_KEY_RE = re.compile(
    r"^        (enabled|action|match|description|response|limit):(?: (\S.*?))?\s*$"
)
MATCH_MAP_RE = re.compile(r"^          (headers|cookies|response_headers):\s*$")
MATCH_KEY_RE = re.compile(
    r"^          (path|method|source_ip|in|regex|status|headers|cookies|response_headers): "
    r"(\S.*?)\s*$"
)
HEADER_ENTRY_RE = re.compile(r"^            [A-Za-z0-9_][A-Za-z0-9_.-]*: (\S.*?)\s*$")


RESPONSE_STATUS_RE = re.compile(r"\bstatus\s*:\s*(\d+)\b")


def check_response_status(path: Path, number: int, value: str) -> None:
    """Require managed BLOCK response status codes to stay in 400..=599."""
    match = RESPONSE_STATUS_RE.search(value)
    if match:
        status = int(match.group(1))
        if not (400 <= status <= 599):
            raise ValueError(
                f"{path}:{number}: managed rule response status {status} must be in 400..=599"
            )
@dataclass
class Rule:
    name: str
    action: str | None = None


@dataclass
class Category:
    name: str
    enabled: bool = True
    action: str | None = None
    rules: list[Rule] = field(default_factory=list)


def strip_comment(line: str) -> str:
    """Drop a trailing comment while preserving `#` inside quoted scalars."""
    quote: str | None = None
    escaped = False
    for index, character in enumerate(line):
        if escaped:
            escaped = False
            continue
        if quote is not None:
            if character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in ("'", '"'):
            quote = character
            continue
        if character == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def reject_shape(path: Path, number: int, stripped: str) -> None:
    raise ValueError(
        f"{path}:{number}: unrecognised rule-file structure {stripped!r}; "
        "the gate accepts only `  - name: NAME` category entries, "
        "`      - name: NAME` rule entries, and plain block keys at the "
        "canonical columns"
    )


def canonical_text(path: Path) -> str:
    """Read a rule file only when its line model matches the runtime parser."""
    data = path.read_bytes()
    for index, byte in enumerate(data):
        if byte == 0x0D and not (index + 1 < len(data) and data[index + 1] == 0x0A):
            raise ValueError(
                f"{path}: bare carriage return; only LF and CRLF line endings are accepted"
            )
    text = data.decode("utf-8")
    for character in text:
        code = ord(character)
        if character in NONCANONICAL_WHITESPACE:
            raise ValueError(
                f"{path}: U+{code:04X} is a Unicode line break or "
                "whitespace; the gate accepts only LF/CRLF and ASCII indentation"
            )
        if (code < 0x20 and character not in ("\t", "\r", "\n")) or code == 0x7F:
            raise ValueError(
                f"{path}: U+{code:04X} is an ASCII control character; "
                "the gate rejects control bytes in rule files"
            )
        if character.isspace() and character not in (" ", "\t", "\r", "\n"):
            raise ValueError(
                f"{path}: U+{code:04X} is a Unicode line break or "
                "whitespace; the gate accepts only LF/CRLF and ASCII indentation"
            )
    return text.replace("\r\n", "\n")


def parse(path: Path) -> list[Category]:
    """Read the categories block through the structural allowlist."""
    text = canonical_text(path)
    reject_continuations(path, text)
    categories: list[Category] = []
    current_category: Category | None = None
    current_rule: Rule | None = None
    in_match_map = False
    in_categories = False
    saw_categories = False

    for number, raw in enumerate(text.splitlines(), 1):
        line = strip_comment(raw)
        if not line.strip():
            continue
        leading = line[: len(line) - len(line.lstrip(" \t"))]
        if "\t" in leading:
            raise ValueError(f"{path}:{number}: tabs are not allowed for indentation")
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)

        if not in_categories:
            if stripped.rstrip() == "categories:":
                if saw_categories:
                    raise ValueError(f"{path}:{number}: duplicate categories block")
                saw_categories = True
                in_categories = True
            continue
        if indent == 0:
            if stripped.startswith("-"):
                raise ValueError(
                    f"{path}:{number}: indentless sequence entries are not supported; "
                    "indent category entries by two spaces"
                )
            if not TOP_LEVEL_KEY_RE.match(raw):
                raise ValueError(
                    f"{path}:{number}: unexpected column-0 line inside categories {stripped!r}"
                )
            # A canonical top-level key after the categories block ends it.
            break

        if indent == 2:
            match = CATEGORY_ENTRY_RE.match(line)
            if not match:
                reject_shape(path, number, stripped)
            current_category = Category(name=scalar(match.group(1)))
            categories.append(current_category)
            current_rule = None
            in_match_map = False
            continue

        if indent == 4:
            if CATEGORY_RULES_RE.match(line):
                if current_category is None:
                    reject_shape(path, number, stripped)
                in_match_map = False
                continue
            match = CATEGORY_KEY_RE.match(line)
            if not match or current_category is None:
                reject_shape(path, number, stripped)
            key, value = match.group(1), scalar(match.group(2))
            if key == "enabled":
                lowered = value.lower()
                if lowered not in ("true", "false"):
                    raise ValueError(f"{path}:{number}: invalid enabled value")
                current_category.enabled = lowered == "true"
            elif key == "action":
                action = value.upper()
                if action not in ALLOWED_ACTIONS:
                    raise ValueError(f"{path}:{number}: unknown action {action}")
                current_category.action = action
            elif key == "response":
                check_response_status(path, number, match.group(2))
            continue

        if indent == 6:
            match = RULE_ENTRY_RE.match(line)
            if not match or current_category is None:
                reject_shape(path, number, stripped)
            current_rule = Rule(name=scalar(match.group(1)))
            current_category.rules.append(current_rule)
            in_match_map = False
            continue

        if indent == 8:
            match = RULE_KEY_RE.match(line)
            if not match or current_rule is None:
                reject_shape(path, number, stripped)
            key, value = match.group(1), match.group(2)
            if key == "action" and value is not None:
                action = scalar(value).upper()
                if action not in ALLOWED_ACTIONS:
                    raise ValueError(f"{path}:{number}: unknown action {action}")
                current_rule.action = action
            elif key == "response" and value is not None:
                check_response_status(path, number, value)
            in_match_map = False
            continue

        if indent == 10:
            if MATCH_MAP_RE.match(line):
                in_match_map = True
                continue
            if not MATCH_KEY_RE.match(line):
                reject_shape(path, number, stripped)
            in_match_map = False
            continue

        if indent == 12:
            if not in_match_map or not HEADER_ENTRY_RE.match(line):
                reject_shape(path, number, stripped)
            continue

        reject_shape(path, number, stripped)

    if not saw_categories:
        raise ValueError(f"{path}: no categories block")
    return categories


def _scan_quoted_on_line(
    path: Path, number: int, text: str, start: int, quote: str
) -> int:
    """Return index right after the closing quote on the same line, or raise."""
    index = start + 1
    while index < len(text):
        ch = text[index]
        if quote == '"':
            if ch == "\\":
                if index + 1 >= len(text):
                    raise ValueError(
                        f"{path}:{number}: a multi-line or unterminated double-quoted scalar is not closed"
                    )
                index += 2
                continue
            if ch == '"':
                return index + 1
        else:
            if ch == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                return index + 1
        index += 1
    raise ValueError(
        f"{path}:{number}: a multi-line quoted scalar spans lines and continues "
        "at column 0 or is not closed on the same line"
    )


def _validate_single_line_value(path: Path, number: int, value: str) -> None:
    """Require quoted scalars and flow collections inside categories to close on one line."""
    stripped = value.lstrip(" ")
    if not stripped or stripped.startswith("#"):
        return
    first = stripped[0]
    if first in ("|", ">"):
        raise ValueError(
            f"{path}:{number}: a multi-line block scalar is not permitted inside categories"
        )
    if first in ("'", '"'):
        end = _scan_quoted_on_line(path, number, stripped, 0, first)
        rest = stripped[end:].lstrip(" ")
        if rest and not rest.startswith("#"):
            raise ValueError(
                f"{path}:{number}: unexpected trailing content after quoted scalar {rest!r}"
            )
        return
    if first in ("{", "["):
        depth = 0
        index = 0
        expect_token = True
        while index < len(stripped):
            ch = stripped[index]
            if ch in (" ", "\t"):
                index += 1
                continue
            if ch == "#" and (index == 0 or stripped[index - 1] in (" ", "\t")):
                break
            if expect_token and ch in ("'", '"'):
                index = _scan_quoted_on_line(path, number, stripped, index, ch)
                expect_token = False
                continue
            if ch in ("{", "["):
                depth += 1
                expect_token = True
                index += 1
                continue
            if ch in ("}", "]"):
                if depth == 0:
                    raise ValueError(f"{path}:{number}: unmatched closing {ch!r}")
                depth -= 1
                expect_token = False
                index += 1
                if depth == 0:
                    rest = stripped[index:].lstrip(" ")
                    if rest and not rest.startswith("#"):
                        raise ValueError(
                            f"{path}:{number}: unexpected trailing content after flow collection"
                        )
                    return
                continue
            if ch in (",", ":"):
                expect_token = True
                index += 1
                continue
            expect_token = False
            index += 1
        if depth > 0:
            raise ValueError(
                f"{path}:{number}: a multi-line flow collection spans lines and continues at column 0 or is not closed"
            )


def _extract_value_for_line(raw: str) -> str | None:
    """Return the scalar/flow value part of a block mapping or sequence line."""
    stripped = raw.lstrip(" ")
    if not stripped or stripped.startswith("#"):
        return None
    if stripped.startswith("- "):
        stripped = stripped[2:].lstrip(" ")
        if not stripped:
            return None
        if stripped[0] in ("{", "[", "'", '"', "|", ">"):
            return stripped
    # Find `: ` or trailing `:` in a plain mapping key.
    colon = stripped.find(":")
    if colon == -1:
        return None
    if colon + 1 == len(stripped):
        return ""
    if stripped[colon + 1] in (" ", "\t"):
        return stripped[colon + 1 :]
    return None


def reject_continuations(path: Path, text: str) -> None:
    """Reject values whose block role continues onto a later line.

    Plain scalars containing apostrophes (for example `operator's note`) are
    literal text in YAML, not quote openers. Inspecting only real value-start
    quotes and flow collections avoids quote-state desynchronization while
    rejecting every multi-line quoted scalar, block scalar, or flow collection
    inside the categories block as well as any column-0 continuation before it.
    """
    quote: str | None = None
    flow_depth = 0
    in_categories = False
    lines = text.splitlines()
    for number, raw in enumerate(lines, 1):
        if in_categories:
            if raw and not raw[0].isspace():
                if raw.startswith("#"):
                    continue
                if raw.startswith("-"):
                    raise ValueError(
                        f"{path}:{number}: indentless sequence entries are not supported; "
                        "indent category entries by two spaces"
                    )
                if TOP_LEVEL_KEY_RE.match(raw):
                    in_categories = False
                else:
                    raise ValueError(
                        f"{path}:{number}: a quoted scalar or flow collection spans "
                        "lines and continues at column 0; unexpected column-0 line inside categories"
                    )
            if in_categories:
                value = _extract_value_for_line(raw)
                if value is not None:
                    _validate_single_line_value(path, number, value)
                continue

        # Outside categories: track real value-start multi-line quotes/flows so
        # no preceding scalar can swallow the `categories:` header or hide a
        # column-0 continuation.
        if (quote is not None or flow_depth > 0) and raw and not raw[0].isspace():
            raise ValueError(
                f"{path}:{number}: a quoted scalar or flow collection spans "
                "lines and continues at column 0; the gate cannot verify "
                "which lines belong to the categories block"
            )
        if quote is None and flow_depth == 0:
            if raw.rstrip() == "categories:":
                in_categories = True
                continue
            value = _extract_value_for_line(raw)
            if value is None:
                continue
            scan = value.lstrip(" ")
            if not scan or scan.startswith("#") or scan[0] not in ("'", '"', "{", "["):
                continue
            expect_token = True
        else:
            scan = raw
            expect_token = flow_depth > 0

        index = 0
        while index < len(scan):
            character = scan[index]
            if quote == '"':
                if character == "\\":
                    index += 2
                    continue
                if character == '"':
                    quote = None
                    expect_token = False
            elif quote == "'":
                if character == "'":
                    if index + 1 < len(scan) and scan[index + 1] == "'":
                        index += 2
                        continue
                    quote = None
                    expect_token = False
            else:
                if character == "#" and (index == 0 or scan[index - 1].isspace()):
                    break
                if expect_token and character in ("'", '"'):
                    quote = character
                elif character in ("{", "["):
                    flow_depth += 1
                    expect_token = True
                elif character in ("}", "]") and flow_depth > 0:
                    flow_depth -= 1
                    expect_token = False
                elif character in (",", ":"):
                    expect_token = True
                elif not character.isspace():
                    expect_token = False
            index += 1
    if quote is not None or flow_depth > 0:
        raise ValueError(
            f"{path}: a quoted scalar or flow collection is not closed; "
            "the gate cannot verify the categories block"
        )


def load_allowlist(path: Path) -> set[str]:
    """Read reviewed category names.

    A rule-level ALLOW is never permitted, so a ``rule`` entry is rejected
    instead of being accepted and ignored.
    """
    allowed: set[str] = set()
    if not path.exists():
        return allowed
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = strip_comment(raw).strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] != "category":
            raise ValueError(
                f"{path}:{number}: expected `category NAME`; rule-level ALLOW is never permitted"
            )
        allowed.add(parts[1])
    return allowed


def check(path: Path, allowed: set[str]) -> list[str]:
    problems: list[str] = []
    for category in parse(path):
        if category.action == "ALLOW":
            if category.name not in allowed:
                problems.append(
                    f"{path}: category `{category.name}` uses ALLOW without a reviewed entry"
                )
            if category.enabled:
                problems.append(
                    f"{path}: ALLOW category `{category.name}` must stay disabled"
                )
        for rule in category.rules:
            if rule.action == "ALLOW":
                problems.append(
                    f"{path}: rule `{category.name}/{rule.name}` uses ALLOW; "
                    "rule-level ALLOW is never permitted"
                )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path(".github/rules-policy-allowlist"),
        help="reviewed ALLOW entries",
    )
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args()

    try:
        allowed = load_allowlist(args.allowlist)
        problems: list[str] = []
        for path in args.files:
            problems.extend(check(path, allowed))
    except (OSError, ValueError) as error:
        print(f"rules policy check failed: {error}", file=sys.stderr)
        return 1

    if problems:
        print("rules policy check failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("rules policy check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
