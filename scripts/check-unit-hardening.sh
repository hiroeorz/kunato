#!/bin/sh
# Verify that the shipped systemd units keep their hardening defaults.
#
# The exposure score is a heuristic and its weights change between systemd
# releases. The exact directives below are the regression guard; review both
# after a systemd upgrade.
set -eu

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

command -v systemd-analyze >/dev/null 2>&1 || {
    echo "systemd-analyze is required" >&2
    exit 1
}

check_unit() {
    unit=$1
    needs_bind_cap=$2
    # --threshold is a percentage of the maximum exposure score.
    err=$(mktemp)
    trap 'rm -f "$err"' EXIT

    if ! report=$(systemd-analyze security --offline=yes --threshold=20 "$unit" 2>"$err"); then
        cat "$err" >&2
        printf '%s\n' "$report" >&2
        exit 1
    fi

    # systemd-analyze logs a typo in a setting and keeps going, so fail on any
    # parse warning instead of trusting the score alone.
    if grep -Eiq 'failed to parse|unknown (key|lvalue)|invalid' "$err"; then
        cat "$err" >&2
        exit 1
    fi

    if [ "$needs_bind_cap" = "yes" ]; then
        for directive in \
            'AmbientCapabilities=CAP_NET_BIND_SERVICE' \
            'CapabilityBoundingSet=CAP_NET_BIND_SERVICE'
        do
            if ! grep -qxF "$directive" "$unit"; then
                echo "missing hardening directive ($unit): $directive" >&2
                exit 1
            fi
        done
    else
        if ! grep -qxF 'CapabilityBoundingSet=' "$unit"; then
            echo "missing empty CapabilityBoundingSet= ($unit)" >&2
            exit 1
        fi
    fi

    for directive in \
        'NoNewPrivileges=true' \
        'ProtectSystem=strict' \
        'ProtectHome=true' \
        'PrivateTmp=true' \
        'ProtectProc=invisible' \
        'ProcSubset=pid' \
        'PrivateDevices=true' \
        'ProtectClock=true' \
        'ProtectKernelTunables=true' \
        'ProtectKernelModules=true' \
        'ProtectKernelLogs=true' \
        'ProtectControlGroups=true' \
        'ProtectHostname=true' \
        'RestrictNamespaces=true' \
        'RestrictRealtime=true' \
        'RestrictSUIDSGID=true' \
        'LockPersonality=true' \
        'MemoryDenyWriteExecute=true' \
        'SystemCallArchitectures=native' \
        'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' \
        'SystemCallFilter=@system-service landlock_create_ruleset landlock_add_rule landlock_restrict_self' \
        'UMask=0077' \
        'RemoveIPC=true'
    do
        if ! grep -qxF "$directive" "$unit"; then
            echo "missing hardening directive ($unit): $directive" >&2
            exit 1
        fi
    done

    for prefix in 'MemoryMax=' 'TasksMax='; do
        if ! grep -q "^${prefix}" "$unit"; then
            echo "missing resource limit ($unit): ${prefix}" >&2
            exit 1
        fi
    done

    rm -f "$err"
    trap - EXIT
    echo "unit hardening OK: $unit"
}

if [ $# -gt 0 ]; then
    case "$1" in
        *rules-update.service) check_unit "$1" no ;;
        *) check_unit "$1" yes ;;
    esac
else
    check_unit "$script_dir/../packaging/kunato.service" yes
    check_unit "$script_dir/../packaging/kunato-console.service" yes
    check_unit "$script_dir/../packaging/kunato-rules-update.service" no
fi
