# Landlock and seccomp sandbox design (v2)

Status: implemented. `kunato` (proxy), `kunato console`, `kunato update-rules`,
and `kunato edr` apply this two-stage ratchet design before creating the Tokio
runtime.

## 1. Scope

Kunato runs as an unprivileged service on a server that may also host the
origin application. A remote code execution in Kunato must not become a simple
path to read origin files, modify Kunato's own managed rule set, pivot between
the proxy and monitoring console, execute a shell, allocate executable memory,
or exercise unused kernel interfaces.

The design combines OS-level privilege separation with two unprivileged kernel
confinement layers applied in-process with zero added crate dependencies:

- **Separated state directories and service accounts**:
  - `kunato` (proxy): reads `/var/lib/kunato/rules` (strictly read-only) and
    owns `/var/lib/kunato/acme/{account,certs}`.
  - `kunato-console`: owns `/var/lib/kunato/console` and optionally reads
    `/var/lib/kunato/acme/certs` (never `acme/account/account.key`).
  - `kunato-updater` (`kunato-rules-update.timer` / `.service`): owns
    `/var/lib/kunato/rules` and runs `kunato update-rules --due`.
- **Two-stage Landlock ratchet (ABI 1–6)**:
  - **Stage 1** (pre-init, single-threaded) confines filesystem access while
    one-shot startup inputs are loaded and listening sockets are bound.
    `EXECUTE` is handled and never granted.
  - **Stage 2** (post-bind, still single-threaded) drops `CAP_NET_BIND_SERVICE`
    (and every other capability for non-root runs), removes one-shot paths
    (manual TLS private keys, CA trust stores, `console-token` parent, and for
    the console `kunato.yaml` and GeoIP/ASN databases), applies **ABI 4 TCP
    bind/connect port rules**, and enables **ABI 6 IPC scoping**
    (`LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL`).
- **Single-program seccomp filter** (installed *after* Landlock Stage 2 and
  `PR_SET_DUMPABLE(0)`):
  - Locks out `landlock_*`, `seccomp`, `capset`, `listen`, and
    `prctl(PR_SET_DUMPABLE, ...)`.
  - Uses a profile-scoped syscall **allowlist** by default on static `musl`
    builds (where `socket(AF_UNIX, ...)` is also denied while
    `socketpair(AF_UNIX, ...)` remains permitted for Tokio's Unix signal pipe),
    and a hardened **deny-list** by default on dynamically linked `glibc`
    builds (keeping `socket(AF_UNIX, ...)` for `nss-resolve`).
  - Shared guards in both modes: native audit-architecture check and x32 bit
    check (`KILL_PROCESS`), `clone3 -> ENOSYS`, `clone` `CLONE_NEW*` flag
    denial, `mmap`/`mprotect` `PROT_EXEC` (W^X) denial, `socket`/`socketpair`
    family and `SOCK_STREAM`/`SOCK_DGRAM` type check, and a strict `prctl`
    option allowlist (`PR_SET_NAME`, `PR_GET_NAME`, `PR_GET_DUMPABLE`,
    `PR_GET_SECCOMP`, `PR_GET_NO_NEW_PRIVS`).

### 1.1 Out of scope and residual risks

- **In-memory TLS private keys** (and, when ACME is enabled, `account.key` and
  outbound port-443 traffic inside the proxy process): inherent to a
  single-process proxy. Protecting them against arbitrary memory read requires
  splitting into `control` and `worker` processes.
- **Stage-2 parent-directory inheritance**: Landlock evaluates stacked rulesets
  by directory hierarchy, so a Stage-1-only file stored inside a directory that
  remains granted in Stage 2 (for example manual TLS keys under
  `/etc/kunato/tls/` when `/etc/kunato` stays readable for `kunato.yaml` hot
  reload, or the default `console-token` inside `console.storage_dir`) stays
  reachable through that parent grant after Stage 2. Deployments that want
  strict Stage-2 revocation of manual TLS keys or `console-token` should place
  those files outside any Stage-2 directory (such as `/etc/kunato-tls/` or
  `/etc/kunato-console/`).
- **IP-level egress filtering** (for example blocking `169.254.169.254:80` when
  the upstream itself listens on port 80, or arbitrary hosts on an allowed port,
  or UDP destinations): Landlock ABI 4 filters TCP ports only. See section 8 for
  an optional `nftables` host egress snippet keyed on `meta skuid` / cgroupv2.
- **Metadata-only queries (`stat`)**: Landlock does not hide existence or size
  of paths outside the allowlist.
- **In-process `CLONE_NEWUSER` / `chroot` / `pivot_root`**: deliberately omitted
  so systemd can keep `RestrictNamespaces=true` and avoid exposing kernel user
  namespace attack surface.
- **`kunato upgrade`, `kunato log`, `kunato init`**: administrative CLI commands
  outside the daemon threat model.
- **Non-Linux or unsupported architectures**: compiled via a stub module that
  returns `SandboxError::Unsupported`.

## 2. State layout and OS user isolation

```text
/etc/kunato/                   root:kunato-config             0750
  kunato.yaml                  root:kunato-config             0640
  overrides.yaml               root:kunato-config             0640 (optional)
  tls/                         root:kunato                    0750 (manual proxy TLS)
    cert.pem                   root:kunato                    0640
    key.pem                    root:kunato                    0640

/var/lib/kunato/               root:root                      0755 (traverse only)
  rules/                       kunato-updater:kunato-rules    0750
    rules.yaml                 kunato-updater:kunato-rules    0640
    rules.yaml.update-state    kunato-updater:kunato-rules    0640
  acme/                        kunato:kunato-certs            0750
    account/                   kunato:kunato                  0700
      account.key              kunato:kunato                  0600
    certs/                     kunato:kunato-certs            2750 (0700 if not shared)
      cert.pem                 kunato:kunato-certs            0640 (0600 if not shared)
      cert.meta.json           kunato:kunato-certs            0640 (0600 if not shared)
  console/                     kunato-console:kunato-console  0700
    history.sqlite3            kunato-console:kunato-console  0600
    edr-state.json             kunato-console:kunato-console  0600
    console-token              kunato-console:kunato-console  0600
```

- `DEFAULT_RULES_FILE` is `/var/lib/kunato/rules/rules.yaml`.
- Because `kunato-updater`'s primary group is `kunato-rules`, newly written rule
  and state files inherit `kunato-updater:kunato-rules` without calling
  `fchown`. Unprivileged updater runs skip `fchown` completely; only `geteuid() == 0`
  (such as initial installer runs) calls `fchown`.
- When a remote console reuses `<acme.cache_dir>/certs/cert.pem`,
  `cert_share_mode` sets `certs/` file permissions to `0640` and skips directory
  `chmod` whenever `(mode & 0o777)` already matches, preserving `setgid`
  (`2750`) under systemd's `RestrictSUIDSGID=true`.
- Every relative path in `kunato.yaml` resolves against `kunato.yaml`'s parent
  directory (`src/config/mod.rs`, `PreparedSpec::read`).

## 3. Two-stage enforcement order

1. Parse CLI flags and initialize logging (still 1 thread).
2. Read `kunato.yaml` **once** via `PreparedSpec::read` (applies global defaults
   and resolves all relative paths without opening `rules_file`,
   `overrides_file`, TLS keys, or external GeoIP/ASN databases).
3. If `sandbox.mode == off`, skip policy derivation, directory creation,
   capability drop, and confinement completely (only warning at startup and
   rejecting `sandbox` block edits during hot reload).
4. Build `SandboxPlan` (`for_proxy`, `for_console`, `for_rules_updater`, or
   `for_edr`). Note: because stacked Landlock layers are evaluated as their
   **intersection**, `stage1` is always a superset of `stage2` (enforced by a
   unit test).
5. `SandboxPlan::enter_stage1()`:
   - `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`
   - Create exact missing writable directories (`prepare_write_dirs`) and refresh
     canonical paths across both stages.
   - Pre-open `/proc/self/status` (`ThreadCountProbe`) and verify thread count == 1
     (falling back to `/proc/self/task` if `/proc/self/status` cannot be opened;
     fails closed in `require` mode). The descriptor stays on `Stage1Guard` so
     `/proc` does not need to be added to Landlock.
   - Install **Landlock Layer 1** (`handled_access_fs` for the running ABI;
     `handled_access_net = 0`, `scoped = 0` so Layer 2 can apply exact port
     sets without widening Layer 1).
6. Execute synchronous one-shot startup work on the single main thread:
   - Compile external rules/overrides/GeoIP/ASN from the in-memory `PreparedSpec`.
   - Load manual TLS certificates/keys into `rustls::ServerConfig`.
   - Load platform root CAs once into `Arc<rustls::RootCertStore>` (`src/tls_roots.rs`).
   - Load or create `console-token` (`Auth::load`).
   - Synchronously bind TCP and UDP listening sockets (`bind_tcp_std`, `bind_udp_std`).
7. `Stage1Guard::lock_stage2()`:
   - Drop capabilities (`PR_CAP_AMBIENT_CLEAR_ALL` + `SYS_capset` v3 + `SYS_capget`
     zero verification for non-root; drops `CAP_NET_BIND_SERVICE` only when
     `geteuid() == 0` with a warning).
   - Re-verify thread count == 1 by rewinding and re-reading the pre-opened
     `/proc/self/status` descriptor, then immediately close it before Stage 2
     Landlock and seccomp.
   - Stack **Landlock Layer 2** (narrower runtime FS rights + ABI 4 TCP
     `BIND_TCP`/`CONNECT_TCP` rules + ABI 6 `ABSTRACT_UNIX_SOCKET | SIGNAL`).
   - Call `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)`.
   - Install the single **seccomp** BPF filter (`PR_SET_SECCOMP`).
8. Emit the startup summary log, build the multi-threaded Tokio runtime, and
   adopt the pre-bound `std::net` sockets via `from_std` / `quinn::Endpoint::new`.

## 4. Profile path and port matrix

Write directories receive only `READ_FILE | READ_DIR | WRITE_FILE | REMOVE_FILE | MAKE_REG | TRUNCATE`
(never `EXECUTE`, `MAKE_DIR`, `REMOVE_DIR`, `REFER`, device/socket/FIFO/symlink
creation, or `IOCTL_DEV`). Each `O_PATH` descriptor is `fstat`-checked before
`landlock_add_rule` so a type swap cannot pass directory-only rights on a file.

| Profile | Stage 1 only (dropped in Stage 2) | Stage 2 reads | Stage 2 writes | Stage 2 `BIND_TCP` | Stage 2 `CONNECT_TCP` |
| --- | --- | --- | --- | --- | --- |
| `proxy` | manual `tls.{cert,key}_file`, CA roots (if ACME) | `kunato.yaml` lexical + canonical parent, `rules_file` parent (**ro**), `overrides_file` parent, `geoip.database` parent, resolver (if DNS needed) | ACME `account/` & `certs/` (only if ACME enabled; **0 write dirs** for manual TLS) | `∅` | `upstream.port` + ACME directory/origin ports + `53` (if DNS needed) |
| `console` | `kunato.yaml`, `console-token` (file if existing; external parent write if missing), `geoip.database`, `asn_database`, CA roots (if RDAP) | `console.tls` parent (for cert reload; `acme/certs/` only), resolver (if RDAP) | `console.storage_dir` | `∅` (`{0}` if RDAP IPv4 fallback is enabled) | `console.source.port` + RDAP bootstrap ports (`443`, …) + `53` (if RDAP) |
| `rules-updater` | CA roots (if HTTPS URL) | `kunato.yaml`, `overrides_file`, `geoip.database`, resolver (if DNS needed) | `rules_file` parent | `∅` | `url.port`, `checksum_url.port`, `443` (if HTTPS), `53` (if DNS needed) |
| `edr` | — | `--database` file | none | `∅` | `∅` (`socket`/`connect`/`bind` denied in seccomp) |

> Note on `kunato edr` configuration: `kunato edr` loads `kunato.yaml` via
> `PreparedSpec::read` and validates its `sandbox` block fail-closed; only a
> missing config file (`NotFound`) falls back to the default sandbox policy.

> Note on `/etc/resolv.conf`: when `needs_dns` is true, `/run/systemd/resolve`,
> `/run/NetworkManager`, and `/run/resolvconf` are granted as directories so
> atomic replacement of stub resolver files keeps working. Plain `/etc/resolv.conf`
> is granted as a file (never all of `/etc`); if DHCP atomically replaces a
> regular `/etc/resolv.conf` directly in `/etc`, restart the service.
>
> Note on root CAs: native root certificates are loaded once during Stage 1.
> Updating system root CA bundles on disk requires restarting the service.

## 5. Configuration schema

```yaml
sandbox:
  mode: auto      # auto (default) | require | off
  network: auto   # auto (default) | require | off
  seccomp: auto   # auto (default: allowlist on musl, denylist on glibc) | allowlist | denylist
```

- Combining `mode: off` with `network: require` fails configuration validation.
- `kunato --validate` / `kunato validate` probes Landlock ABI (FS/Net/Scope)
  and seccomp availability without confining itself, prints Stage 2 policy
  summaries for enabled profiles, and exits non-zero when `mode: require` or
  `network: require` is not met.

## 6. Path normalization and hot reload

- `normalize_deep` (`src/sandbox/policy.rs`) resolves symlinks left-to-right
  *before* folding `..` (matching POSIX path resolution so a symlink followed by
  `..` cannot resolve lexically to a different directory than the kernel sees),
  re-attaches missing suffix components, and rejects `/`. After
  `prepare_write_dirs`, canonical paths replace the pre-creation entries so
  nested nonexistent directories under symlinked parents never break reloads.
- `watcher::reload_with_sandbox` runs **inside `lock_reload()`** with a single
  `PreparedSpec::read` (no TOCTOU, no double YAML parse):
  - Rejects `sandbox` block changes (even when `mode: off`).
  - When Landlock is active, checks `config_file` (lexical + canonical parent),
    `rules_file`, `overrides_file`, and `geoip.database` (including nonexistent
    optional directories and dangling leaf symlinks whose target escapes the
    active domain), `upstream` IP-to-hostname transitions when DNS was
    excluded, and `upstream` port changes when ABI 4 `CONNECT_TCP` is active.
  - Skips restart-only `tls` paths so editing `tls.cert_file` ahead of a restart
    never blocks urgent WAF rule reloads.
  - Records `Operation::ReloadFailure` and saves `REJECTED_STAMPS` so the
    2-second poll loop logs once per distinct edit instead of spamming every 2s.
    Explicit `SIGHUP` passes `force = true` to re-evaluate immediately.
  - Monitors `<rules_file>.update-state` mtime read-only to refresh
    `kunato_rules_last_success_timestamp_seconds` without recompiling rules.

## 7. systemd units and timer

- `packaging/kunato.service`, `packaging/kunato-console.service`, and
  `packaging/kunato-rules-update.service` (+ `.timer`) list the explicit syscall
  names `landlock_create_ruleset landlock_add_rule landlock_restrict_self`
  rather than `@sandbox` (which was added in systemd 254), keeping Landlock
  active on Debian 12 (252), Ubuntu 22.04 (249), and RHEL 9 (252).
- `kunato-rules-update.timer` runs `kunato update-rules --due` every 15 minutes
  (with 2m boot delay and 2m jitter). `--due` exits 0 without touching the
  network until `next_due` elapses, and writes a `min(interval, 10m)` retry
  backoff on failure.
- All three service units enforce `MemoryMax=`, `TasksMax=`, `OOMScoreAdjust=`,
  and pass `scripts/check-unit-hardening.sh` (threshold 20%, zero parse warnings).

## 8. Optional host egress firewall (`nftables`)

Because Landlock ABI 4 restricts TCP ports rather than destination IP addresses,
deployments that want to block cloud metadata (`169.254.169.254`) or non-upstream
loopback endpoints on the same port can add a host `nftables` rule matching
`meta skuid kunato` (or `socket cgroupv2`):

```nft
table inet kunato_egress {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid "kunato" ip daddr 169.254.169.254 drop
    meta skuid "kunato" ip daddr 127.0.0.1 tcp dport != 3000 drop
    meta skuid "kunato" ip6 daddr ::1 tcp dport != 3000 drop
  }
}
```

Adjust port `3000` (and allow DNS/ACME egress as needed) to match `upstream`.

## 9. Module layout and verification

```text
src/tls_roots.rs         # Shared Stage 1 native root CA loader
src/sandbox/
  mod.rs                 # SandboxProbe, SandboxReport, Stage1Guard, non-Linux stub
  policy.rs              # Profile, SandboxPlan, ActiveSandbox, normalize_deep
  landlock.rs            # ABI 1–6 RulesetAttr, PathBeneath, NetPortAttr, fstat checks
  caps.rs                # PR_CAP_AMBIENT_CLEAR_ALL + SYS_capset v3 + capget check
  bpf.rs                 # Label-based cBPF assembler + test cBPF evaluator
  seccomp.rs             # Single BPF generator (musl allowlist / glibc denylist)
tests/sandbox.rs         # Binary startup, --validate, edr, and child-process enforcement
```

Unit tests evaluate generated BPF programs through the in-tree cBPF interpreter,
verify ABI 1–6 struct sizes and rights masks, enforce `stage2 ⊆ stage1`, and
test multi-level symlink reload and default proxy/console isolation.
`tests/sandbox.rs` spawns isolated single-threaded child processes (`--test-threads=1`)
to verify real kernel `EACCES`/`EPERM`/`ENOSYS` denials in both `denylist` and
`allowlist` modes.
