#!/bin/sh
# Kunato installer for Linux servers. Run it through sudo:
#
#   curl -fsSL https://raw.githubusercontent.com/hiroeorz/kunato/main/scripts/install.sh | sudo sh
#
# Run with --help for all options.
set -eu

REPO="hiroeorz/kunato"
BASE_URL="${KUNATO_BASE_URL:-https://github.com/$REPO/releases/download}"
DEFAULT_RULES_URL="https://raw.githubusercontent.com/$REPO/main/dist/rules.yaml"
RELEASE_PUBLIC_KEY="RWS744VDWQt2ID29WdV+zUCBjEe7s64K6tCDCKK6cpRbmYL4k5E3RLwQ"
CONFIG_PATH="/etc/kunato/kunato.yaml"
CONFIG_DIR="/etc/kunato"
TLS_DIR="/etc/kunato/tls"
STATE_DIR="/var/lib/kunato"
RULES_DIR="$STATE_DIR/rules"
RULES_FILE="$RULES_DIR/rules.yaml"
ACME_DIR="$STATE_DIR/acme"
CONSOLE_DIR="$STATE_DIR/console"
BIN_PATH="/usr/local/bin/kunato"
UNIT_PATH="/etc/systemd/system/kunato.service"
CONSOLE_UNIT_PATH="/etc/systemd/system/kunato-console.service"
UPDATER_UNIT_PATH="/etc/systemd/system/kunato-rules-update.service"
UPDATER_TIMER_PATH="/etc/systemd/system/kunato-rules-update.timer"

VERSION="${KUNATO_VERSION:-}"
UPSTREAM="${KUNATO_UPSTREAM:-}"
DEFAULT_UPSTREAM="http://127.0.0.1:3000"
LISTEN="[::]:443"
TLS_CERT=""
TLS_KEY=""
ACME_DOMAINS=""
ACME_CONTACT=""
ACME_STAGING=0
ALLOWED_HOSTS=""
RULES_URL="$DEFAULT_RULES_URL"
NO_START=0
NO_BANNER=0
ALLOW_EMPTY_RULES=0
ASSUME_YES=0
ALLOW_UNVERIFIED=0
ALLOW_DOWNGRADE=0
UNINSTALL=0
PURGE=0

log() { printf 'kunato-install: %s\n' "$*"; }
die() {
    printf 'kunato-install: error: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Kunato installer for Linux servers.

Usage:
  curl -fsSL https://raw.githubusercontent.com/hiroeorz/kunato/main/scripts/install.sh | sudo sh
  curl -fsSL ... | sudo sh -s -- --upstream http://127.0.0.1:3000 --tls-cert cert.pem --tls-key key.pem --yes

Options:
  --version TAG        Release tag to install (default: the latest release).
  --upstream URL       Upstream server the WAF forwards to (required on first install).
  --listen ADDR        Address to listen on (default: [::]:443).
  --tls-cert PATH      PEM certificate chain; copied to /etc/kunato/tls/cert.pem.
  --tls-key PATH       PEM private key; copied to /etc/kunato/tls/key.pem.
  --acme-domain DOMAIN Obtain Let's Encrypt certificates automatically (repeatable).
  --acme-contact EMAIL Contact email registered with the ACME account.
  --acme-staging       Use the Let's Encrypt staging directory (for testing).
  --allowed-host HOST  Host name or IP clients use to reach this server; added
                       to allowed_hosts (repeatable). ACME domains are added
                       automatically.
  --rules-url URL      Managed rule set URL (default: dist/rules.yaml on main).
  --no-start           Install and validate, but do not enable/start the service.
  --no-banner          Do not print the banner after a successful install.
  --allow-empty-rules  Start kunato even when the initial rules download fails
                       (an empty rule set blocks nothing).
  --allow-unverified   Continue without minisign when SHA256SUMS cannot be
                       signature-verified. Not recommended for production.
  --allow-downgrade    Install a release older than the running binary.
  --yes                Never prompt; fail instead of asking.
  --uninstall          Stop the service and remove the binary and unit file.
  --purge              With --uninstall, also remove /etc/kunato and /var/lib/kunato.
  --help               Show this help.

Environment:
  KUNATO_BASE_URL      Override the release download base URL (must be https://).
  KUNATO_NO_BANNER     Skip the banner after a successful install.
  NO_COLOR             Disable banner colors; the banner still prints.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version requires a value"
            VERSION="$2"
            shift 2
            ;;
        --upstream)
            [ $# -ge 2 ] || die "--upstream requires a value"
            UPSTREAM="$2"
            shift 2
            ;;
        --listen)
            [ $# -ge 2 ] || die "--listen requires a value"
            LISTEN="$2"
            shift 2
            ;;
        --tls-cert)
            [ $# -ge 2 ] || die "--tls-cert requires a value"
            TLS_CERT="$2"
            shift 2
            ;;
        --tls-key)
            [ $# -ge 2 ] || die "--tls-key requires a value"
            TLS_KEY="$2"
            shift 2
            ;;
        --acme-domain)
            [ $# -ge 2 ] || die "--acme-domain requires a value"
            ACME_DOMAINS="${ACME_DOMAINS:+$ACME_DOMAINS }$2"
            shift 2
            ;;
        --acme-contact)
            [ $# -ge 2 ] || die "--acme-contact requires a value"
            ACME_CONTACT="$2"
            shift 2
            ;;
        --acme-staging)
            ACME_STAGING=1
            shift
            ;;
        --allowed-host)
            [ $# -ge 2 ] || die "--allowed-host requires a value"
            [ -n "$2" ] || die "--allowed-host must not be empty"
            case "$2" in
                *[[:space:]]*) die "--allowed-host must not contain whitespace" ;;
            esac
            ALLOWED_HOSTS="${ALLOWED_HOSTS:+$ALLOWED_HOSTS }$2"
            shift 2
            ;;
        --rules-url)
            [ $# -ge 2 ] || die "--rules-url requires a value"
            RULES_URL="$2"
            shift 2
            ;;
        --no-start)
            NO_START=1
            shift
            ;;
        --no-banner)
            NO_BANNER=1
            shift
            ;;
        --allow-empty-rules)
            ALLOW_EMPTY_RULES=1
            shift
            ;;
        --allow-unverified)
            ALLOW_UNVERIFIED=1
            shift
            ;;
        --allow-downgrade)
            ALLOW_DOWNGRADE=1
            shift
            ;;
        --yes)
            ASSUME_YES=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE=1
            shift
            ;;
        --help | -h)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1 (see --help)"
            ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "must run as root; pipe the script to sudo sh"
[ "$(uname -s)" = "Linux" ] || die "kunato targets Linux only"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
if [ -n "$TLS_CERT" ] && [ -z "$TLS_KEY" ]; then
    die "--tls-key is required together with --tls-cert"
fi
if [ -n "$TLS_KEY" ] && [ -z "$TLS_CERT" ]; then
    die "--tls-cert is required together with --tls-key"
fi
if [ -n "$TLS_CERT" ] && [ -n "$ACME_DOMAINS" ]; then
    die "--acme-domain cannot be combined with --tls-cert/--tls-key"
fi

detect_target() {
    case "$(uname -m)" in
        x86_64 | amd64) printf '%s' "x86_64-unknown-linux-musl" ;;
        aarch64 | arm64) printf '%s' "aarch64-unknown-linux-musl" ;;
        *) die "unsupported architecture: $(uname -m)" ;;
    esac
}

nologin_shell() {
    for shell in /usr/sbin/nologin /sbin/nologin /usr/bin/false /bin/false; do
        if [ -x "$shell" ]; then
            printf '%s' "$shell"
            return
        fi
    done
    printf '%s' "/bin/false"
}

ask() {
    question="$1"
    default="$2"
    if [ "$ASSUME_YES" -eq 1 ] || [ ! -r /dev/tty ]; then
        printf '%s' "$default"
        return
    fi
    if [ -n "$default" ]; then
        printf '%s [%s]: ' "$question" "$default" >/dev/tty
    else
        printf '%s: ' "$question" >/dev/tty
    fi
    if IFS= read -r answer < /dev/tty; then
        :
    else
        answer=""
    fi
    if [ -n "$answer" ]; then
        printf '%s' "$answer"
    else
        printf '%s' "$default"
    fi
}

fetch_latest_version() {
    api="https://api.github.com/repos/$REPO/releases/latest"
    tag=$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 "$api" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
    [ -n "$tag" ] || die "could not determine the latest release; pass --version"
    printf '%s' "$tag"
}

version_lt() {
    [ "$1" != "$2" ] || return 1
    first=$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)
    [ "$first" = "$1" ]
}

stop_service_if_present() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop kunato-rules-update.timer 2>/dev/null || true
        systemctl stop kunato-rules-update.service 2>/dev/null || true
        systemctl stop kunato-console 2>/dev/null || true
        systemctl stop kunato 2>/dev/null || true
    fi
}

# Normalize one service-owned tree. `chown -h` changes a symlink itself instead
# of its target; `chmod` follows a final symlink, so it runs through an inline
# guard that skips an entry which changed type after find's test. `-execdir`
# executes each batch in the file's directory, so the parent path is not
# re-resolved from find's earlier traversal.
normalize_tree() {
    tree=$1
    owner=$2
    dir_mode=$3
    file_mode=$4
    find "$tree" -xdev -execdir chown -h "$owner" {} + 2>/dev/null || true
    find "$tree" -xdev -type d \
        -execdir sh -c 'mode=$1; shift; for path do [ -L "$path" ] || chmod "$mode" "$path"; done' sh "$dir_mode" {} + \
        2>/dev/null || true
    find "$tree" -xdev -type f \
        -execdir sh -c 'mode=$1; shift; for path do [ -L "$path" ] || chmod "$mode" "$path"; done' sh "$file_mode" {} + \
        2>/dev/null || true
}

# Chown-only normalization for a tree whose file modes are already specific
# (ACME certificate and key material).
normalize_owner() {
    tree=$1
    owner=$2
    find "$tree" -xdev -execdir chown -h "$owner" {} + 2>/dev/null || true
}

show_banner() {
    [ "$NO_BANNER" -eq 0 ] || return 0
    [ -z "${KUNATO_NO_BANNER:-}" ] || return 0
    [ -t 1 ] || return 0
    [ -x "$BIN_PATH" ] || return 0
    printf '\n'
    "$BIN_PATH" banner 2>/dev/null || true
}

ensure_group() {
    group=$1
    if ! getent group "$group" >/dev/null 2>&1; then
        log "creating the $group system group"
        groupadd --system "$group"
    fi
}

ensure_users() {
    shell=$(nologin_shell)
    for group in kunato-config kunato-rules kunato-certs; do
        ensure_group "$group"
    done

    if ! id -u kunato >/dev/null 2>&1; then
        log "creating the kunato system user"
        useradd --system --no-create-home --shell "$shell" \
            --groups kunato-config,kunato-rules,kunato-certs kunato
    else
        usermod -a -G kunato-config,kunato-rules,kunato-certs kunato
    fi

    if ! id -u kunato-console >/dev/null 2>&1; then
        log "creating the kunato-console system user"
        useradd --system --no-create-home --shell "$shell" \
            --groups kunato-config,kunato-certs kunato-console
    else
        usermod -a -G kunato-config,kunato-certs kunato-console
    fi

    if ! id -u kunato-updater >/dev/null 2>&1; then
        log "creating the kunato-updater system user"
        useradd --system --no-create-home --shell "$shell" \
            --gid kunato-rules --groups kunato-config kunato-updater
    else
        usermod -g kunato-rules -a -G kunato-config kunato-updater
    fi
}

copy_tls_material() {
    [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ] || return 0
    [ -f "$TLS_CERT" ] || die "certificate file not found: $TLS_CERT"
    [ -f "$TLS_KEY" ] || die "key file not found: $TLS_KEY"
    log "installing TLS material into $TLS_DIR"
    install -d -m 0750 -o root -g kunato "$TLS_DIR"
    install -m 0640 -o root -g kunato "$TLS_CERT" "$TLS_DIR/cert.pem"
    install -m 0640 -o root -g kunato "$TLS_KEY" "$TLS_DIR/key.pem"
}

install_release() {
    TARGET=$(detect_target)
    if [ -z "$VERSION" ]; then
        log "resolving the latest release"
        VERSION=$(fetch_latest_version)
    fi
    case "$VERSION" in
        v*) ;;
        *) VERSION="v$VERSION" ;;
    esac
    case "$VERSION" in
        "" | *[!A-Za-z0-9._-]*) die "invalid version tag: $VERSION" ;;
    esac

    current_version="${KUNATO_CURRENT_VERSION:-}"
    if [ -z "$current_version" ] && [ -x "$BIN_PATH" ]; then
        current_version=$("$BIN_PATH" --version 2>/dev/null | awk '{print $2}' | head -n 1)
    fi
    if [ -n "$current_version" ] && [ "$ALLOW_DOWNGRADE" -ne 1 ]; then
        current_tag="v${current_version#v}"
        if version_lt "$VERSION" "$current_tag"; then
            die "refusing to downgrade from $current_tag to $VERSION; pass --allow-downgrade to override"
        fi
    fi

    tarball="kunato-$VERSION-$TARGET.tar.gz"
    workdir=$(mktemp -d)
    trap 'rm -rf "$workdir"' EXIT INT TERM

    log "downloading $tarball"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 \
        "$BASE_URL/$VERSION/$tarball" -o "$workdir/$tarball" ||
        die "failed to download $BASE_URL/$VERSION/$tarball"
    if [ -n "${KUNATO_VERIFIED_SHA256SUMS:-}" ] && [ -f "$KUNATO_VERIFIED_SHA256SUMS" ]; then
        cp "$KUNATO_VERIFIED_SHA256SUMS" "$workdir/SHA256SUMS"
    else
        curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 \
            "$BASE_URL/$VERSION/SHA256SUMS" -o "$workdir/SHA256SUMS" ||
            die "failed to download SHA256SUMS"
        if command -v minisign >/dev/null 2>&1; then
            curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 \
                "$BASE_URL/$VERSION/SHA256SUMS.minisig" -o "$workdir/SHA256SUMS.minisig" ||
                die "failed to download SHA256SUMS.minisig"
            log "verifying SHA256SUMS signature"
            minisign -Vm "$workdir/SHA256SUMS" -x "$workdir/SHA256SUMS.minisig" \
                -P "$RELEASE_PUBLIC_KEY" >/dev/null ||
                die "SHA256SUMS signature verification failed"
        elif [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
            log "warning: minisign is not installed and --allow-unverified was given; SHA256SUMS was only checksum-verified over HTTPS"
        else
            die "minisign is required to verify the release signature; install minisign or re-run with --allow-unverified"
        fi
    fi

    log "verifying the checksum"
    (
        cd "$workdir"
        grep -E "  (\./)?$tarball\$" SHA256SUMS > checksum.txt ||
            die "SHA256SUMS does not list $tarball"
        sha256sum -c checksum.txt
    )

    log "extracting and installing $tarball"
    tar --no-same-owner --no-same-permissions -xzf "$workdir/$tarball" -C "$workdir"
    binary=$(find "$workdir" -maxdepth 3 -type f -name kunato -print -quit)
    [ -n "$binary" ] || die "archive does not contain the kunato binary"
    install -m 0755 "$binary" "$BIN_PATH"

    unit=$(find "$workdir" -maxdepth 3 -type f -name kunato.service -print -quit)
    if [ -n "$unit" ]; then
        install -m 0644 "$unit" "$UNIT_PATH"
    elif [ ! -f "$UNIT_PATH" ]; then
        die "archive does not contain kunato.service and no unit file is installed"
    fi

    console_unit=$(find "$workdir" -maxdepth 3 -type f -name kunato-console.service -print -quit)
    if [ -n "$console_unit" ]; then
        install -m 0644 "$console_unit" "$CONSOLE_UNIT_PATH"
    fi

    updater_unit=$(find "$workdir" -maxdepth 3 -type f -name kunato-rules-update.service -print -quit)
    if [ -n "$updater_unit" ]; then
        install -m 0644 "$updater_unit" "$UPDATER_UNIT_PATH"
    fi

    updater_timer=$(find "$workdir" -maxdepth 3 -type f -name kunato-rules-update.timer -print -quit)
    if [ -n "$updater_timer" ]; then
        install -m 0644 "$updater_timer" "$UPDATER_TIMER_PATH"
    fi
}

run_initial_update_rules() {
    if command -v setpriv >/dev/null 2>&1; then
        if (cd / && setpriv --reuid=kunato-updater --regid=kunato-rules --init-groups -- test -r "$CONFIG_PATH"); then
            (cd / && setpriv --reuid=kunato-updater --regid=kunato-rules --init-groups -- "$BIN_PATH" update-rules --config "$CONFIG_PATH")
            return
        fi
        log "warning: $CONFIG_PATH is not readable by kunato-updater; running initial update-rules as root (adjust group ownership to kunato-config for kunato-rules-update.timer)"
    elif command -v runuser >/dev/null 2>&1; then
        if (cd / && runuser -u kunato-updater -- test -r "$CONFIG_PATH"); then
            (cd / && runuser -u kunato-updater -- "$BIN_PATH" update-rules --config "$CONFIG_PATH")
            return
        fi
        log "warning: $CONFIG_PATH is not readable by kunato-updater; running initial update-rules as root (adjust group ownership to kunato-config for kunato-rules-update.timer)"
    fi
    "$BIN_PATH" update-rules --config "$CONFIG_PATH"
}

initialize_configuration() {
    ensure_users
    # Normalization follows service-writable paths. Stop the services before
    # the first root mutation: while they run, a compromised service can swap a
    # directory for a symlink between the check and the chown/chmod that
    # follows it. `main` starts them again after the configuration validates.
    stop_service_if_present
    for check_dir in "$STATE_DIR" "$RULES_DIR" "$ACME_DIR" "$ACME_DIR/account" "$ACME_DIR/certs" "$CONSOLE_DIR"; do
        [ ! -L "$check_dir" ] || die "$check_dir must not be a symbolic link"
    done
    install -d -m 0750 -o root -g kunato-config "$CONFIG_DIR"
    copy_tls_material
    install -d -m 0755 -o root -g root "$STATE_DIR"
    install -d -m 0750 -o kunato-updater -g kunato-rules "$RULES_DIR"
    install -d -m 0750 -o kunato -g kunato-certs "$ACME_DIR"
    install -d -m 0700 -o kunato -g kunato "$ACME_DIR/account"
    install -d -m 2750 -o kunato -g kunato-certs "$ACME_DIR/certs"
    install -d -m 0700 -o kunato-console -g kunato-console "$CONSOLE_DIR"

    had_rules=0
    if [ -f "$RULES_FILE" ]; then
        had_rules=1
    fi

    if [ -f "$CONFIG_PATH" ]; then
        log "keeping the existing configuration at $CONFIG_PATH"
        if [ ! -L "$CONFIG_PATH" ]; then
            cfg_group=$(stat -c '%G' "$CONFIG_PATH" 2>/dev/null || true)
            if [ "$cfg_group" = "kunato" ]; then
                log "updating group ownership of $CONFIG_PATH to kunato-config"
                chgrp -h kunato-config "$CONFIG_PATH"
            fi
        fi
    else
        if [ -z "$UPSTREAM" ]; then
            if [ "$ASSUME_YES" -eq 1 ] || [ ! -r /dev/tty ]; then
                die "--upstream is required for a fresh install"
            fi
            UPSTREAM=$(ask "Upstream URL (the web server Kunato protects)" "$DEFAULT_UPSTREAM")
        fi
        if [ -z "$TLS_CERT" ] && [ -z "$ACME_DOMAINS" ] && [ "$LISTEN" != "${LISTEN#*:443}" ]; then
            answer=$(ask "Let's Encrypt domain(s), comma separated (also added to allowed_hosts; empty to provide a certificate)" "")
            ACME_DOMAINS=$(printf '%s' "$answer" | tr ',' ' ')
            if [ -z "$ACME_DOMAINS" ]; then
                TLS_CERT=$(ask "TLS certificate path (empty to listen without TLS)" "")
                if [ -n "$TLS_CERT" ]; then
                    TLS_KEY=$(ask "TLS private key path" "")
                    [ -n "$TLS_KEY" ] || die "a private key is required when a certificate is configured"
                    copy_tls_material
                fi
            fi
        fi
        if [ -z "$TLS_CERT" ] && [ -z "$ACME_DOMAINS" ] && [ "$ASSUME_YES" -eq 1 ] && [ "$LISTEN" != "${LISTEN#*:443}" ]; then
            die "--tls-cert/--tls-key or --acme-domain is required when listening on :443; use --listen for setups behind another TLS-terminating proxy"
        fi
        if [ -z "$TLS_CERT" ] && [ -z "$ACME_DOMAINS" ]; then
            log "warning: listening without TLS material; ensure a proxy or load balancer terminates TLS"
        fi

        log "writing $CONFIG_PATH"
        install -d -m 0750 -o root -g kunato-config "$CONFIG_DIR"
        set -- --upstream "$UPSTREAM" --listen "$LISTEN" --rules-url "$RULES_URL" --output "$CONFIG_PATH"
        if [ -n "$TLS_CERT" ]; then
            set -- "$@" --cert-file "$TLS_DIR/cert.pem" --key-file "$TLS_DIR/key.pem"
        fi
        # Entries may contain shell glob characters (`*.example.com`, `[::1]`).
        # Disable pathname expansion so they reach `init` verbatim.
        set -f
        for domain in $ACME_DOMAINS; do
            set -- "$@" --acme-domain "$domain"
        done
        for host in $ALLOWED_HOSTS; do
            set -- "$@" --allowed-host "$host"
        done
        set +f
        # A decoy site needs a concrete public origin. The installer knows one
        # only when an ACME domain or an allowed host was supplied; otherwise
        # ask once and write an explicitly disabled block when none is given.
        if [ -z "$ACME_DOMAINS" ] && [ -z "$ALLOWED_HOSTS" ]; then
            DECOY_ORIGIN=""
            if [ "$ASSUME_YES" -eq 0 ]; then
                DECOY_ORIGIN=$(ask "Public HTTPS origin for local decoys (empty to disable)" "")
            fi
            if [ -n "$DECOY_ORIGIN" ]; then
                set -- "$@" --decoy-origin "$DECOY_ORIGIN"
            else
                set -- "$@" --no-decoys
                log "warning: no public origin supplied; local decoys are disabled in $CONFIG_PATH"
            fi
        fi
        if [ -n "$ACME_CONTACT" ]; then
            set -- "$@" --acme-contact "$ACME_CONTACT"
        fi
        if [ "$ACME_STAGING" -eq 1 ]; then
            set -- "$@" --acme-staging
        fi
        "$BIN_PATH" init "$@"
        chown root:kunato-config "$CONFIG_PATH"
        chmod 0640 "$CONFIG_PATH"
        log "the generated configuration uses mode: blocking: BLOCK rules and behavioral/decoy blocks are enforced. To record first, regenerate with 'kunato init --detection' (or set mode: detection), review the audit log, then switch back to blocking."
    fi

    if [ "$had_rules" -eq 0 ] || [ ! -f "$RULES_FILE.update-state" ]; then
        [ ! -L "$RULES_DIR" ] || die "$RULES_DIR must not be a symbolic link"
        normalize_tree "$RULES_DIR" kunato-updater:kunato-rules 0750 0640
        log "downloading the managed rule set"
        if run_initial_update_rules; then
            :
        elif [ "$ALLOW_EMPTY_RULES" -eq 1 ]; then
            log "warning: initial rules download failed; starting with an empty rule set per --allow-empty-rules"
            # Write from the root-owned configuration directory and rename over
            # the state path. A shell redirect would follow a symlink planted
            # in the service-owned state directory and truncate its target as
            # root.
            empty_rules_tmp=$(mktemp "$CONFIG_DIR/.rules-empty.XXXXXX")
            printf 'categories: []\n' >"$empty_rules_tmp"
            chmod 0640 "$empty_rules_tmp"
            mv -f "$empty_rules_tmp" "$RULES_FILE" || {
                rm -f "$empty_rules_tmp"
                die "failed to write the empty rule set to $RULES_FILE"
            }
        else
            die "the initial rules download failed; fix the network or --rules-url and re-run the installer (kunato update-rules --config $CONFIG_PATH retries it; --allow-empty-rules starts without rules anyway)"
        fi
    fi
    # `init`, `--allow-empty-rules`, and any root fallback `update-rules` run
    # as root; normalize each separated state subtree to its dedicated service
    # user without following a final symlink. The services stay stopped until
    # `main` restarts them after validation. A local process running as a
    # service user outside systemd is the remaining window, so a full fix still
    # needs descriptor-relative fchownat/fchmod.
    chown root:root "$STATE_DIR"
    chmod 0755 "$STATE_DIR"
    normalize_tree "$RULES_DIR" kunato-updater:kunato-rules 0750 0640

    chown kunato:kunato-certs "$ACME_DIR"
    chmod 0750 "$ACME_DIR"
    normalize_tree "$ACME_DIR/account" kunato:kunato 0700 0600
    normalize_owner "$ACME_DIR/certs" kunato:kunato-certs
    [ ! -L "$ACME_DIR/certs" ] && chmod 2750 "$ACME_DIR/certs" || true

    normalize_tree "$CONSOLE_DIR" kunato-console:kunato-console 0700 0600

    "$BIN_PATH" validate --config "$CONFIG_PATH"
}

uninstall() {
    log "stopping and disabling the kunato services"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now kunato-rules-update.timer 2>/dev/null || true
        systemctl stop kunato-rules-update.service 2>/dev/null || true
        systemctl disable --now kunato-console 2>/dev/null || true
        systemctl disable --now kunato 2>/dev/null || true
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -f "$BIN_PATH" "$UNIT_PATH" "$CONSOLE_UNIT_PATH" "$UPDATER_UNIT_PATH" "$UPDATER_TIMER_PATH"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$CONFIG_DIR" "$STATE_DIR"
        log "removed $CONFIG_DIR and $STATE_DIR"
    else
        log "kept $CONFIG_DIR and $STATE_DIR; pass --purge to remove them"
    fi
    log "uninstalled"
}

main() {
    if [ "$UNINSTALL" -eq 1 ]; then
        uninstall
        return
    fi
    command -v systemctl >/dev/null 2>&1 || die "systemd is required to install kunato"

    install_release
    initialize_configuration

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
    fi
    if [ "$NO_START" -eq 1 ]; then
        log "installed $VERSION; service not started (--no-start)"
        show_banner
        return
    fi

    log "enabling kunato and (re)starting the service"
    systemctl enable kunato
    # restart also starts a stopped service; it always picks up the binary
    # installed above, which a running process would otherwise keep serving
    # from the deleted inode until the next manual restart.
    systemctl restart kunato || true
    sleep 1
    if systemctl is-active --quiet kunato; then
        log "kunato $VERSION is running; metrics: 127.0.0.1:9090/metrics"
    else
        stop_service_if_present
        die "kunato failed to start; inspect the logs with: kunato log -n 50 (or journalctl -u kunato -e)"
    fi

    if [ -f "$UPDATER_TIMER_PATH" ]; then
        log "enabling kunato-rules-update.timer"
        systemctl enable --now kunato-rules-update.timer || true
    fi

    if [ -f "$CONSOLE_UNIT_PATH" ]; then
        if systemctl is-enabled --quiet kunato-console; then
            log "restarting the enabled kunato-console service"
            if ! systemctl restart kunato-console; then
                log "note: kunato-console did not start; inspect: journalctl -u kunato-console -e"
            fi
            sleep 1
            if systemctl is-active --quiet kunato-console; then
                log "console is running; open the configured console.listen address (default http://127.0.0.1:9091/)"
            else
                log "note: kunato-console is not active; set console.enabled: true in the configuration, then run: systemctl restart kunato-console"
                log "inspect its logs with: journalctl -u kunato-console -e"
            fi
        else
            log "the monitoring console is disabled; to enable it, set console.enabled: true and run: systemctl enable --now kunato-console"
        fi
    fi
    show_banner
}

main
