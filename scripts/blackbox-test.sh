#!/usr/bin/env bash
# One-command black-box test for Kunato.
#
# Builds kunato, the example upstream, and the blackbox driver, starts the
# upstream and Kunato with a copy of rules.example.yaml that does not trust the
# test client, replays blackbox/requests/blocked.txt and allowed.txt, and prints
# a colored pass/fail report with latency statistics.
#
# Usage:
#   scripts/blackbox-test.sh [--skip-build] [--workdir DIR] [--parallelism N]
#                            [--color auto|always|never]
#
# Exit status: 0 when every allowed request is forwarded, every blocked request
# is stopped, and the upstream access count matches; 1 otherwise.

set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/.." && pwd)
cd "$repo_root"

skip_build=0
workdir=""
parallelism=5
color="auto"

while [ $# -gt 0 ]; do
    case "$1" in
        --skip-build) skip_build=1 ;;
        --workdir)
            workdir=$2
            shift
            ;;
        --parallelism)
            parallelism=$2
            shift
            ;;
        --color)
            color=$2
            shift
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done

if [ -z "$workdir" ]; then
    workdir=$(mktemp -d /tmp/kunato-blackbox.XXXXXX)
fi
mkdir -p "$workdir"
config="$workdir/rules-test.yaml"
rules_under_test="$repo_root/dist/rules.yaml"
blackbox_log="$workdir/blackbox.log"
upstream_log="$workdir/upstream.log"
kunato_log="$workdir/kunato.log"
upstream_pidfile="$workdir/upstream.pid"
kunato_pidfile="$workdir/kunato.pid"

if [ "$skip_build" -eq 0 ]; then
    echo "building kunato, the example upstream, and the blackbox driver..."
    cargo build --release
    cargo build --release --example upstream
    cargo build --release --manifest-path blackbox/Cargo.toml
fi

# Exercise the exact categories file that the daily job signs. The shipped
# `kunato init` layout has an empty inline category list and a managed
# `rules_file`, so the test configuration mirrors that layout instead of
# testing a locally filtered copy of rules.example.yaml.
python3 - "$repo_root/rules.example.yaml" "$rules_under_test" "$config" <<'PY'
import re
import sys

TOP_LEVEL_KEY_RE = re.compile(r"^[a-z][a-z0-9_]*:")

source, rules_under_test, destination = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(source, encoding="utf-8").read().splitlines(keepends=True)
result = []
in_categories = False
saw_categories = False
for number, line in enumerate(lines, 1):
    if not in_categories and line.rstrip("\r\n") == "categories:":
        if saw_categories:
            raise SystemExit(f"{source}:{number}: duplicate categories block")
        saw_categories = True
        in_categories = True
        continue
    if in_categories:
        if TOP_LEVEL_KEY_RE.match(line):
            in_categories = False
        elif line and not line[0].isspace() and not line.startswith("#"):
            raise SystemExit(
                f"{source}:{number}: unexpected column-0 line inside categories: {line.rstrip()!r}"
            )
        else:
            continue
    result.append(line)
if not saw_categories:
    raise SystemExit(f"{source}: no top-level categories block")
result.append("\ncategories: []\n")
result.append(f"rules_file: {rules_under_test}\n")
open(destination, "w", encoding="utf-8").writelines(result)
PY

port_open() {
    local port=$1
    if command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | grep -q ":$port "
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null
    fi
}

for port in 3000 8080 9090; do
    if port_open "$port"; then
        echo "port $port is already in use; stop the process using it first" >&2
        exit 1
    fi
done

# Start a command in its own session and record the real pid, so cleanup works
# even when bash inserts a wrapper shell around the background job.
start_detached() {
    local pidfile=$1
    shift
    setsid sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "$pidfile" "$@" &
}

cleanup() {
    if [ -n "${blackbox_pid:-}" ]; then
        kill "$blackbox_pid" 2>/dev/null || true
    fi
    for pidfile in "$kunato_pidfile" "$upstream_pidfile"; do
        [ -f "$pidfile" ] || continue
        pid=$(cat "$pidfile" 2>/dev/null || true)
        [ -n "$pid" ] || continue
        kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null || true
    done
    for _ in $(seq 1 20); do
        alive=0
        for pidfile in "$kunato_pidfile" "$upstream_pidfile"; do
            [ -f "$pidfile" ] || continue
            pid=$(cat "$pidfile" 2>/dev/null || true)
            if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                alive=1
            fi
        done
        if [ "$alive" -eq 0 ]; then
            break
        fi
        sleep 0.1
    done
    for pidfile in "$kunato_pidfile" "$upstream_pidfile"; do
        [ -f "$pidfile" ] || continue
        pid=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$pid" ]; then
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
    done
}

trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM

start_detached "$upstream_pidfile" ./target/release/examples/upstream --listen 127.0.0.1:3000 \
    >"$upstream_log" 2>&1 </dev/null
upstream_pid=$!
start_detached "$kunato_pidfile" ./target/release/kunato --config "$config" --disable-protection --log-level debug \
    >"$kunato_log" 2>&1 </dev/null
kunato_pid=$!

ready=0
for _ in $(seq 1 100); do
    if ! kill -0 "$upstream_pid" 2>/dev/null; then
        echo "the example upstream exited during startup:" >&2
        tail -n 20 "$upstream_log" >&2 || true
        exit 1
    fi
    if ! kill -0 "$kunato_pid" 2>/dev/null; then
        echo "kunato exited during startup:" >&2
        tail -n 20 "$kunato_log" >&2 || true
        exit 1
    fi
    if port_open 8080 && port_open 3000; then
        ready=1
        break
    fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    echo "kunato and the upstream did not become ready; see $kunato_log" >&2
    exit 1
fi

# Run the blocked phase first and count upstream accesses before the allowed
# phase begins, so a blocked request that reached the origin cannot be masked
# by a local 200 response during the allowed phase.
./blackbox/target/release/kunato-blackbox \
    --blocked blackbox/requests/blocked.txt \
    --addr 127.0.0.1:8080 \
    --parallelism "$parallelism" >"$blackbox_log" 2>&1 &
blackbox_pid=$!
set +e
wait "$blackbox_pid"
driver_status=$?
set -e
blackbox_pid=
if [ "$driver_status" -ne 0 ]; then
    echo "the black-box driver failed in blocked phase (exit $driver_status); see $blackbox_log" >&2
    tail -n 20 "$blackbox_log" >&2 || true
    exit 1
fi

blocked_upstream_count=$(python3 - "$upstream_log" <<'PY'
import re
import sys

ansi = re.compile(r"\x1b\[[0-9;]*m")
access = re.compile(r"\baccess\b")
count = 0
with open(sys.argv[1], encoding="utf-8", errors="replace") as handle:
    for raw in handle:
        if access.search(ansi.sub("", raw)):
            count += 1
print(count)
PY
)

./blackbox/target/release/kunato-blackbox \
    --allowed blackbox/requests/allowed.txt \
    --addr 127.0.0.1:8080 \
    --parallelism "$parallelism" >>"$blackbox_log" 2>&1 &
blackbox_pid=$!
set +e
wait "$blackbox_pid"
driver_status=$?
set -e
blackbox_pid=
if [ "$driver_status" -ne 0 ]; then
    echo "the black-box driver failed in allowed phase (exit $driver_status); see $blackbox_log" >&2
    tail -n 20 "$blackbox_log" >&2 || true
    exit 1
fi

set +e
python3 "$script_dir/blackbox-report.py" "$blackbox_log" \
    --blocked blackbox/requests/blocked.txt \
    --allowed blackbox/requests/allowed.txt \
    --upstream "$upstream_log" \
    --blocked-upstream-count "$blocked_upstream_count" \
    --color "$color"
status=$?
set -e

echo
echo "logs: blackbox=$blackbox_log kunato=$kunato_log upstream=$upstream_log"
echo "test config: $config"
exit "$status"
