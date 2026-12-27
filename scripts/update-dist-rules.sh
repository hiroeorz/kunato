#!/bin/sh
# Regenerate dist/rules.yaml (categories only) from rules.example.yaml and
# refresh dist/rules.yaml.sha256. Run after every change to the rule set.
#
# The published file must stay inside the rule-set format that the newest
# release implements: installs with rules_update enabled download it directly.
# scripts/check-rules-compat.sh is the gate; see "Rule set format
# compatibility" in docs/development.md.
set -eu

root=$(cd -- "$(dirname -- "$0")/.." && pwd)
example="$root/rules.example.yaml"
dist="$root/dist/rules.yaml"

mkdir -p "$root/dist"
{
    printf '%s\n' \
        '# Kunato managed rule set (categories only).' \
        '# Generated from rules.example.yaml by scripts/update-dist-rules.sh; do not edit.' \
        '# Downloaded daily by installs with rules_update enabled and verified by sha256.' \
        ''
    awk '
        /^categories:/ { printing = 1; print; next }
        printing && /^[a-z][a-z0-9_]*:/ { exit }
        printing && /^[^[:space:]#]/ {
            print "error: unexpected column-0 line inside categories: " $0 > "/dev/stderr"
            exit 1
        }
        printing { print }
    ' "$example"
} > "$dist"

(
    cd "$root/dist"
    sha256sum rules.yaml > rules.yaml.sha256
)
echo "updated $dist"
echo "re-sign $dist with the rules key before publishing: ./scripts/sign-artifact.sh KEY $dist"
