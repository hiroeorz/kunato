#!/bin/sh
# Load-order, namespace, and alias smoke test for the split console UI.
# Requires node; exits nonzero when a module fails to load or a shared
# binding is missing from window.KUNATO_CONSOLE.
set -eu
if ! command -v node >/dev/null 2>&1; then
    echo "ui-smoke: node is required" >&2
    exit 1
fi
exec node "$(dirname "$0")/ui-smoke.js" "$@"
