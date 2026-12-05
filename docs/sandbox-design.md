# Landlock and seccomp sandbox design

Status: implemented. The proxy and console apply this design before creating
the Tokio runtime. The deferred items are called out in section 8 and section
13.

## 1. Scope

Kunato runs as an unprivileged service on a server that also hosts the origin
application. A remote code execution in Kunato must not become an easy path to
read the origin's files, execute a shell, or exercise kernel interfaces that
Kunato does not need.

The design uses two independent kernel mechanisms:

- **Landlock** for a deny-by-default filesystem allowlist. The proxy can read
  only the configuration, rules, certificates, CA data, resolver files, and
  state directories it needs; writable directories are limited to the state it
  owns.
- **seccomp** for a syscall deny-list on top of the systemd allowlist. The
  proxy never executes another program and does not need namespace, mount,
  ptrace, BPF, io_uring, userfaultfd, or module syscalls.

Both mechanisms are unprivileged. They are applied before any Tokio runtime
thread is created. No new dependency is required: the `libc` crate is already
a dependency and the seccomp BPF program is built in-tree.

### 1.1 Out of scope

- `chroot`, `RootDirectory`, `pivot_root`, and user namespaces.
- Network namespaces and firewall policy. Landlock TCP port rules are also
  deferred (see section 8).
- cgroup resource limits. They are a necessary companion for "do not affect
  the origin", but they are not part of this document.
- Protecting the TLS private key from the proxy itself. The proxy must read it
  to terminate TLS; a compromise can exfiltrate it. Key isolation, rotation,
  and HSM use are separate work.
- Preventing the proxy from sending arbitrary requests to its configured
  upstream. That is the proxy's purpose; the origin remains the authority for
  its own authorization.

## 2. Threat model

The assumed attacker has achieved arbitrary code execution in the proxy or the
console through a remotely reachable parser, protocol, or dependency bug.

Without an in-process sandbox, the attacker can:

- read world-readable origin files (`/var/www/...`, `.env`, backups) and the
  configured TLS key;
- execute `/bin/sh`, curl, or another binary available in the service's view;
- connect to loopback databases, caches, administrative endpoints, and
  pathname UNIX sockets;
- reach the cloud metadata endpoint;
- use io_uring, userfaultfd, process_vm, or other kernel interfaces that the
  service does not need;
- consume memory, CPU, and file descriptors until the origin is affected.

The sandbox reduces the first, second, and fifth items directly. It reduces the
third only partially: Landlock does not mediate UNIX domain sockets, and a
seccomp deny-list cannot inspect the address passed to `connect`. Network and
resource controls remain a separate deployment layer.

Only the main configuration file is read before enforcement, because the
allowlist cannot be built before the configured paths are known. It is a local,
trusted input. External GeoIP databases, rules files, and overrides are not
opened until the ruleset is active. Remote request handling starts only after
both mechanisms are active.

## 3. Architecture

### 3.1 Process profiles

There are two profiles. They use the same implementation but different path
sets.

| Profile | Process | Reads | Writes |
| --- | --- | --- | --- |
| Proxy | `kunato` | config, rules, overrides, TLS cert/key, ACME cache, GeoIP, CA, resolver | rules parent (when updates are enabled), ACME cache |
| Console | `kunato console` | config, console TLS cert/key, GeoIP, ASN database, CA, resolver | console storage, token parent |

The proxy must not read the console database. The console must not read the
proxy's rules or TLS private key unless its own TLS configuration names that
path. The default state layout shares `/var/lib/kunato`; Landlock cannot subtract
a child from an allowed parent, so a later change may split the state into
`/var/lib/kunato/proxy` and `/var/lib/kunato/console`. That is a layout change,
not part of this design.

### 3.2 Enforcement order

1. Parse the CLI and initialize logging.
2. Parse the main configuration and resolve the paths it names, **without**
   reading `rules_file`, `overrides_file`, or an external GeoIP database. This
   is the `config::load_paths` operation described in section 7.
3. Build the profile's `SandboxPolicy` from those paths.
4. Apply `PR_SET_NO_NEW_PRIVS`, then seccomp, then Landlock. The policy prepares
   the required writable directories and verifies that the process still has
   exactly one thread before installing Landlock. Landlock cannot cover an
   existing thread; a second task here is a startup failure, not a warning.
5. Load the full configuration (`config::load`), now under the active sandbox.
6. Create the Tokio runtime and start the proxy or console.

The main configuration read in step 2 is local, trusted work; it is needed to
learn `sandbox.mode` and the path names. No rules or external database are read
before enforcement. The full configuration and every runtime thread are created
after the seccomp filter and Landlock ruleset are active.

### 3.3 Why before the runtime

Landlock applies to the calling thread and to threads created later. It does not
retroactively restrict threads that already exist. `#[tokio::main]` creates the
multi-threaded runtime before `run()` executes, so applying the ruleset inside
`run()` would confine only the main thread. This was confirmed experimentally:
a thread started before `landlock_restrict_self` could still read `/etc/passwd`,
while a thread created afterwards received `EACCES`.

seccomp has the same per-thread property and can use `SECCOMP_FILTER_FLAG_TSYNC`
to synchronize existing threads. The design does not rely on TSYNC: the filter
is installed before the runtime, so the simple inherited filter is sufficient.

The top-level entry point therefore changes from `#[tokio::main]` to a
synchronous `main` with a small pre-runtime section, followed by a manually
built runtime. CLI commands that need their own execution environment (`log`,
`upgrade`) are not sandboxed at all. `console` uses the same pre-runtime path
with the console profile.

## 4. Filesystem policy

### 4.1 Rights

`handled_access_fs` contains every filesystem right supported by the running
Landlock ABI. All rights are handled, but `LANDLOCK_ACCESS_FS_EXECUTE` is never
granted to any path. A file that is not under an allowed rule cannot be opened,
created, removed, renamed, truncated, or executed.

| Rule kind | Access granted |
| --- | --- |
| Read directory | `READ_FILE`, `READ_DIR` |
| Read file | `READ_FILE` |
| Write directory | read rights, `WRITE_FILE`, `REMOVE_FILE`, `REMOVE_DIR`, `MAKE_REG`, `MAKE_DIR`, `TRUNCATE`, `REFER` |

Rules do not grant `MAKE_CHAR`, `MAKE_BLOCK`, `MAKE_FIFO`, `MAKE_SOCK`, or
`MAKE_SYM`. The proxy has no reason to create device nodes, named pipes, or
UNIX sockets. `REFER` is omitted on ABI 1, where it is not supported;
`TRUNCATE` is omitted before ABI 3. `IOCTL_DEV` is added only when an ABI that
supports it is present and no device file is allowed anyway.

Landlock does not mediate metadata-only operations such as `stat`: a path that
is outside the allowlist can still have its existence and size observed. This
is accepted. The read restriction applies to opening the file, not to querying
its inode. A future chroot or namespace layer would hide even that metadata, but
chroot is out of scope.

### 4.2 Directory rules, not file rules

Landlock rules are tied to the inode hierarchy at the time they are added. If a
rule is added for a single file and that file is later replaced by
`rename`/`renameat` (the atomic-write pattern used by `rules_update`,
certificate deployment, and the console's EDR state), the new inode is not
covered by the old rule and access is denied.

The policy therefore grants **directories** for every file that can be replaced:

- the configuration directory;
- the rules file's parent, and the overrides file's parent;
- the TLS certificate and key directories;
- the ACME cache directory;
- the console storage directory;
- the GeoIP/ASN database directories.

Fixed files that are not replaced at runtime (for example
`/etc/resolv.conf`) may be granted as files. Replacing them requires a service
restart; the reload path reports the sandbox restriction rather than a bare
`EACCES` when it can.

### 4.3 Derived paths

The proxy policy is derived from the initial `ConfigPaths` (section 7). All
paths are made absolute before rules are built. The policy builder must use the
same resolution as the loader:

- `rules_file`, `overrides_file`, `geoip.database`, and
  `console.ip_info.asn_database` relative paths already resolve against the
  configuration file's directory;
- `tls.cert_file`, `tls.key_file`, `tls.acme.cache_dir`, `console.storage_dir`,
  `console.auth.token_file`, and `console.tls` paths are currently interpreted
  by the process working directory. They are made absolute at startup with the
  same cwd interpretation.

A later consistency change may resolve every configured path against the
configuration directory. That changes deployment semantics and is not folded
into the sandbox change.

| Source | Access | Missing |
| --- | --- | --- |
| `--config` parent | read | required; fail startup |
| `rules_file` parent | read; read/write when `rules_update.enabled` | read when the parent exists, create when updates are enabled |
| `overrides_file` parent | read when configured | skip when the parent is absent; a file may be added later |
| `tls.cert_file`, `tls.key_file` parents | read | required when TLS is manual |
| `tls.acme.cache_dir` | read/write | create when ACME is enabled |
| `geoip.database` parent | read | read when configured and the parent exists |
| resolver files/directories | read | skip when absent |
| CA directories | read | skip when absent |
| dynamic loader paths (glibc builds only) | read | skip when absent |

A writable directory that does not exist yet cannot be passed to
`landlock_add_rule`: the `O_PATH` open fails. The startup must therefore prepare
the exact writable directories before applying the ruleset:

- create `tls.acme.cache_dir` and `console.storage_dir` with mode 0700 when
  their features are enabled;
- create the rules parent when `rules_update` is enabled;
- create the console token parent only when it is inside an already-created
  service-owned state directory; otherwise require it to exist;
- add the configured rules/overrides parent when it exists, so a file can be
  created later without widening the ruleset;
- never fall back to granting the nearest parent, which would widen the policy.

This preparation runs as the unprivileged service user. If it fails, startup
fails with the path and the permission error. The ACME and console code already
create these directories later; the sandbox preparation makes the same operation
happen once, before enforcement.

The console policy replaces the rules/TLS/ACME rows with:

| Source | Access | Missing |
| --- | --- | --- |
| `--config` file | read | required; the console reads the file once |
| `console.storage_dir` | read/write | create |
| `console.auth.token_file` parent | read/write | create when auth is enabled |
| `console.tls.cert_file`, `console.tls.key_file` parents | read | required when configured |
| `geoip.database` parent | read | skip when not configured |
| `console.ip_info.asn_database` parent | read | skip when not configured |

Fixed read-only entries:

- `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/gai.conf`,
  `/etc/host.conf`;
- `/run/systemd/resolve` for a systemd-resolved stub resolver;
- `/etc/ssl/certs`, `/etc/ssl/cert.pem`, `/etc/pki/tls/certs`,
  `/etc/pki/ca-trust/extracted/pem`, `/usr/share/ca-certificates`;
- `/dev/urandom` and `/dev/random` when the platform's randomness provider uses
  the device rather than `getrandom`;
- for dynamically linked builds only: `/etc/ld.so.cache`, `/lib`, `/lib64`,
  `/usr/lib`, and `/usr/lib64`. Release builds use the musl static target, so
  these are not part of the production policy.

`SSL_CERT_FILE` and `SSL_CERT_DIR` are honored by adding the named path to the
read set. An environment value that is not an absolute path is rejected.
`TMPDIR` is not granted. The daemon's SQLite configuration uses
`temp_store = MEMORY`; `kunato upgrade` uses a temporary directory but is a
root CLI command outside this profile.

### 4.4 Validation

The policy builder rejects:

- a relative path that cannot be made absolute;
- `/` as a directory rule (it would allow the whole host);
- a path containing `..` after lexical normalization;
- an empty path;
- more than 128 entries (a bound, not a limit expected in practice).

Existing paths are canonicalized where possible so a symlink cannot silently
widen the rule. A missing path is normalized from its parent; a future creation
inside an allowed directory remains allowed, while a missing parent is reported
as a configuration error for required entries.

Duplicate paths are merged with the union of their rights before the ruleset is
built; a path that is both read-only and writable is added once with the write
rights. A write rule on a parent already covers its children, but a child rule
is still added when a distinct child is configured. Landlock has no subtractive
rule, so a read-only child cannot be carved out of a writable parent.

### 4.5 Hot reload

The Landlock ruleset is immutable and cannot be widened. The file watcher
([`src/config/watcher.rs`](../src/config/watcher.rs)) must therefore check a
candidate configuration against the startup policy before replacing the active
snapshot:

1. Parse the candidate with `config::load_paths` (no rules files, no external
   GeoIP). This is essential: `config::load_settings` is not sufficient because
   it opens an external GeoIP database before the policy can be checked.
2. Compare every sandbox-relevant path with the startup policy.
3. If a path is outside the policy or the `sandbox` block changed, reject the
   reload with an explicit "restart required" message and keep the previous
   configuration.
4. Otherwise run the full `config::load` under the active sandbox.

A changed `rules_file`, `overrides_file`, `geoip.database`, console storage,
TLS path, or sandbox mode is a restart-requiring change. A rules file whose
content changes inside the same allowed directory is not.

## 5. seccomp policy

### 5.1 Filter shape

Two small linear BPF programs are stacked with successive `prctl` calls:

1. The deny-list filter loads `seccomp_data.arch`; a non-native audit
   architecture kills the process. It then loads `seccomp_data.nr`, applies the
   x32 guard on x86_64, checks the deny-list, and returns
   `SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)` on a match.
2. The socket-domain filter checks `socket` and `socketpair` domains and allows
   only `AF_INET`, `AF_INET6`, and `AF_UNIX`.
3. Both filters return `SECCOMP_RET_ALLOW` otherwise.

The filter is installed with `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`
after `PR_SET_NO_NEW_PRIVS`. `seccomp` and the `landlock_*` syscalls remain
allowed; a compromised process can only add further restrictions.

`EPERM` is used rather than `KILL_PROCESS` so an unexpected dependency failure
is visible as an ordinary error instead of an outage. The exceptions are the
architecture guard, which kills, and the `socket` domain rule, which also
returns `EPERM`.

### 5.2 Deny-list

| Group | Syscalls | Reason |
| --- | --- | --- |
| Execution | `execve`, `execveat` | The proxy and console never spawn a process |
| Process inspection | `ptrace`, `process_vm_readv`, `process_vm_writev`, `process_madvise`, `kcmp`, `pidfd_getfd` | No cross-process inspection |
| Kernel interfaces | `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register` | Not used; high-value exploit surface |
| Mounts and roots | `mount`, `umount2`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`, `open_tree`, `pivot_root`, `chroot` | The application does not manage mounts or roots |
| Namespaces | `setns`, `unshare` | systemd already restricts namespaces; direct runs get the same rule |
| File handles and keys | `open_by_handle_at`, `name_to_handle_at`, `keyctl`, `add_key`, `request_key` | Not used; handle and keyring pivots |
| Modules and reboot | `init_module`, `finit_module`, `delete_module`, `kexec_load`, `kexec_file_load`, `reboot` | Never used by the daemon |
| System administration | `swapon`, `swapoff`, `acct`, `nfsservctl`, `syslog`, `iopl`, `ioperm`, `modify_ldt`, `fanotify_init` | Not used |

Architecture-specific entries (`nfsservctl`, `iopl`, `ioperm`, `modify_ldt`,
`kexec_file_load`, and the io_uring syscalls on older headers) are included only
when the target architecture and libc define them. A missing definition must not
fail the build.

`clone`, `clone3`, `futex`, `rseq`, `membarrier`, `epoll_*`, `eventfd`,
`signalfd`, `timerfd`, `socket`, `connect`, `bind`, `listen`, `accept4`,
`sendmsg`, `recvmsg`, `sendmmsg`, `recvmmsg`, `setsockopt`, `getsockopt`,
`ioctl`, `openat`, `openat2`, `statx`, `getrandom`, `mmap`, `mprotect`,
`madvise`, `renameat2`, `unlinkat`, `mkdirat`, `fchmod`, `fchown`, `fsync`,
`fdatasync`, `sched_*`, `prctl`, `getrlimit`, `prlimit64`, `kill`, `tgkill`,
and `tkill` remain allowed.

Namespace creation through `clone`/`clone3` flags is not filtered here.
systemd's `RestrictNamespaces=true` is the control for the packaged service. A
direct run outside the unit gets the `setns`/`unshare` deny but is not a
supported deployment; a future filter could turn `clone3` into `ENOSYS` and
filter the `clone` namespace flags after verifying the libc fallback.

`kill`/`tgkill`/`tkill` are kept because thread and signal handling depend on
them. A same-UID origin process can still be signalled; separate service users
are the control for that residual risk.

### 5.3 Socket domains

The filter blocks `socket` and `socketpair` for address families Kunato does
not use: `AF_NETLINK`, `AF_PACKET`, `AF_VSOCK`, `AF_ALG`, `AF_XDP`,
`AF_BLUETOOTH`, and any family outside `AF_INET`, `AF_INET6`, `AF_UNIX`. This is
redundant with `RestrictAddressFamilies=` in the systemd unit but protects
direct runs and future unit changes.

**AF_UNIX remains allowed in this design.** A seccomp filter cannot inspect a
socket path, and blocking `AF_UNIX` can break glibc's `nss-resolve`/systemd-
resolved path on non-musl builds. The static musl release does not need NSS
modules, so a future `sandbox.unix_sockets: deny` option can be evaluated for
the release binary. Until then, pathname UNIX sockets (databases, Docker) remain
reachable if filesystem permissions allow; that residual risk is not solved by
Landlock. Network-level isolation or a future AF_UNIX filter is required for it.

### 5.4 Compatibility

The deny-list is deliberately a deny-list, not a complete allowlist. systemd's
`SystemCallFilter=@system-service` is the baseline allowlist; the in-process
filter removes syscalls that the baseline allows but Kunato does not need. This
keeps the application compatible with new libc, Rust, TLS, QUIC, and SQLite
versions without freezing the service to a hand-maintained syscall allowlist.

A future option may add a strict allowlist for high-assurance deployments. It
must be generated from the actual test matrix, not from systemd's groups.

## 6. Configuration

```yaml
sandbox:
  mode: auto        # auto (default) | require | off
```

- `auto`: apply Landlock and seccomp when supported. Log a warning when a
  mechanism is unavailable and continue with the mechanisms that work. A setup
  error (as opposed to an unsupported kernel) fails startup.
- `require`: fail startup unless both mechanisms are active and the complete
  path policy was applied. This is for high-assurance deployments and CI.
- `off`: do not apply either mechanism. Log a warning. Existing restrictions
  from systemd remain. Turning the sandbox on or off requires a restart.

The block may be omitted; `auto` is the default. `sandbox.mode` is validated at
load time and is not part of the managed rule-set format.

Future fields, not part of this design:

- `network: off | ports` for Landlock ABI 4 TCP bind/connect port rules;
- `unix_sockets: allow | deny` for the seccomp socket filter;
- `extra_read_paths` / `extra_write_paths` for deployments with unusual CA or
  database locations.

`kunato --validate` reports the Landlock ABI, seccomp availability, and whether
the derived policy can be applied. In `require` mode an unsupported host makes
validation fail. The generated configuration from `kunato init` omits the block
so new installs use `auto`.

## 7. Module layout and API

```text
src/sandbox/
  mod.rs        # SandboxReport, apply orchestration
  policy.rs     # path derivation and validation from ConfigPaths
  landlock.rs   # ABI detection, rights masking, ruleset construction
  seccomp.rs    # arch guard and BPF program generation
```

Suggested public surface:

```rust
// config: resolves paths without opening rules or external GeoIP.
pub struct ConfigPaths {
    pub config_file: PathBuf,
    pub rules_file: Option<PathBuf>,
    pub overrides_file: Option<PathBuf>,
    pub rules_update_enabled: bool,
    pub tls: Option<TlsPaths>,
    pub acme: Option<AcmePaths>,
    pub geoip_database: Option<PathBuf>,
    pub console: ConsolePaths,
    pub sandbox: config::SandboxSpec,
}

// config::SandboxMode: Auto | Require | Off
pub enum Profile { Proxy, Console }

pub struct SandboxPolicy {
    read_dirs: Vec<PathBuf>,
    read_files: Vec<PathBuf>,
    write_dirs: Vec<PathBuf>,
}

pub struct SandboxReport {
    pub landlock_abi: Option<u32>,
    pub seccomp_active: bool,
}

impl SandboxPolicy {
    pub fn for_proxy(paths: &ConfigPaths) -> Result<Self, SandboxError>;
    pub fn for_console(paths: &ConfigPaths) -> Result<Self, SandboxError>;
    pub fn apply(&self) -> Result<SandboxReport, SandboxError>;
    pub fn check_reload(&self, candidate: &Self) -> Result<(), SandboxError>;
}
```

`ConfigPaths` is produced by `config::load_paths` and is deliberately smaller
than `CompiledConfig`: it must not require the GeoIP database, rules, or
categories to be compiled. The implementation should reuse
`apply_global_defaults` and the normal compile path with empty rule sources and
the external GeoIP/ASN readers disabled, rather than duplicating the defaulting
rules (especially the console TLS/token defaults). `config::load_settings`
remains for callers that need the full settings, but it is used only after
enforcement.

`SandboxMode` and the YAML `SandboxSpec` belong to the configuration schema
(`src/config`) so `ConfigPaths` does not create a `config` → `sandbox`
dependency; the sandbox module consumes them. `SandboxPolicy::apply` takes the
resolved mode as its argument.

`SandboxError` distinguishes unsupported, setup failure, and policy rejection.
It is converted to a new `Error::Sandbox` variant so startup logs name the
mechanism and the offending path without exposing request data.

No request-handling path calls `unwrap()` or `expect()` on sandbox operations;
all failures happen at startup or reload.

## 8. Landlock network rules (deferred)

Landlock ABI 4 adds TCP bind/connect rules by port. It cannot select by IP
address and does not cover UDP. Port rules would be useful against a compromised
proxy reaching a loopback database on a different port, but they can break
rules updates, ACME, HTTP/3-adjacent tooling, or a custom resolver if the
derived port set is incomplete. They are therefore **not part of the first
implementation**.

When enabled later, the rule set is derived as:

- bind: `listen` port, `admin.listen` port when enabled, `console.listen` port
  for the console profile, and port 0 when the configured listener uses an
  ephemeral port;
- connect: upstream port, rules-update URL ports, ACME directory port, DNS over
  TCP port 53, console admin source port, RDAP port 443, and any explicitly
  configured URL port.

The implementation must be gated on ABI 4, tested on kernel 6.7 or later, and
documented as port-only. It does not replace a firewall: an attacker can still
connect to any host on an allowed port.

Even with port rules, the network egress policy for a same-host origin should
use a firewall/network namespace that permits only the upstream and required
outbound destinations. That layer is outside this document.

## 9. systemd unit changes

Both units add the sandbox syscall group:

```ini
SystemCallFilter=@system-service @sandbox
```

`@sandbox` contains `landlock_create_ruleset`, `landlock_add_rule`,
`landlock_restrict_self`, and `seccomp`. Without it, the current
`@system-service` filter blocks the application's sandbox setup with `EPERM`.
`prctl` is already available through `@process`.

[`scripts/check-unit-hardening.sh`](../scripts/check-unit-hardening.sh) must
expect the new value. The rest of the unit stays: `NoNewPrivileges=true`,
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `ProtectSystem=strict`,
`ProtectHome=true`, `PrivateTmp=true`, `ProtectProc=invisible`, `ProcSubset=pid`,
`PrivateDevices=true`, `RestrictNamespaces=true`, `RestrictAddressFamilies=`,
`SystemCallArchitectures=native`, and `MemoryDenyWriteExecute=true`.

Older systemd releases may not know `@sandbox`. The startup report warns when
Landlock or seccomp setup fails with `EPERM`/`ENOSYS`; `sandbox.mode: require`
turns that into a startup failure. Operators of older hosts can use an explicit
syscall list instead of the group.

Resource limits are a separate unit change and are strongly recommended for
same-host deployments: `MemoryMax`, `MemoryHigh`, `CPUQuota`, `TasksMax`,
`IOWeight`, `OOMScoreAdjust`, and `StartLimitBurst`. They are not part of the
Landlock/seccomp implementation.

## 10. Logging and failure behavior

At startup, log one structured record:

```text
sandbox active profile=proxy landlock=abi3 read_dirs=8 write_dirs=2 seccomp=deny-list
```

On degradation:

```text
sandbox unavailable profile=proxy reason="landlock_create_ruleset: EPERM; systemd unit lacks @sandbox"
```

Rules:

- A failure to set `PR_SET_NO_NEW_PRIVS` fails startup in every mode. Neither
  Landlock nor an unprivileged seccomp filter can be installed safely without
  it; the systemd unit already sets `NoNewPrivileges=true`, so this is a setup
  error.
- `auto` + unsupported kernel/LSM, or `EPERM` from a sandbox syscall that a
  systemd filter or LSM denied: warn and continue with the mechanisms that are
  available. This includes a unit that does not yet allow `@sandbox`.
- `auto` + a required path cannot be added, or `EINVAL` from ruleset/filter
  construction: fail startup. This is a configuration, policy, or code error,
  not an unsupported host.
- `auto` + `ENOSYS` from a sandbox syscall: warn and continue.
- `require`: any missing mechanism, `EPERM`, `ENOSYS`, or required path
  failure fails startup.
- `off`: warn that the in-process sandbox is disabled.
- A reload that would require a wider policy is rejected with a message naming
  the path and "restart required"; the previous configuration remains active.

This distinction matters: an older unit without `@sandbox` must not turn the
default `auto` mode into a service outage. The startup warning names the missing
group, and `require` is the explicit fail-closed choice.

`PR_SET_DUMPABLE=0` is set after enforcement so a same-UID process cannot read
the proxy's memory through `/proc/<pid>/mem` or a core dump that is not needed
for operation. `ProtectProc=invisible` remains the systemd-level control.

A startup self-test is a useful follow-up: after applying the ruleset, a newly
created thread attempts to open a known forbidden file and must receive
`EACCES`. If it succeeds, a thread-scope bug exists and startup fails. The
current implementation verifies the thread count before Landlock and relies on
the end-to-end tests for the post-enforcement check.

## 11. Tests

### 11.1 Unit tests

- ABI 1/2/3/4/5 masking: each ABI handles only the rights it supports.
- `config::load_paths` does not read rules, overrides, or an external GeoIP
  database; a reload candidate can be rejected before any out-of-policy open.
- Path normalization: relative paths, `..`, `/`, empty paths, duplicate paths,
  symlinks, and missing optional paths.
- Policy derivation for manual TLS, ACME, external GeoIP, console storage, and
  rules updates.
- BPF program inspection: native architecture guard, each deny-list entry, the
  socket domain checks, and the final `ALLOW`.
- Reload checks: allowed path changes accepted; new paths rejected; sandbox
  mode changes rejected.

### 11.2 Integration tests

Use a child process (fork or a helper binary) so the test harness is not
confined:

- allowed config/state read and write succeed;
- `/etc/passwd`, `/tmp`, and a symlink to a forbidden path are denied;
- `execve("/bin/true")` is denied;
- TCP connect still works; a pathname UNIX socket connect is allowed under the
  current AF_UNIX policy (documented expected result);
- a pre-existing thread is unrestricted, a post-restriction thread is denied,
  and a file rule does not cover an atomically replaced file (the directory-rule
  regression test).

### 11.3 End-to-end tests

Run the existing black-box and lab suites with the sandbox enabled:

- HTTP/1.1, HTTP/2, HTTP/3, WebSocket;
- TLS termination and a real rules-update fetch;
- ACME Pebble issuance and renewal;
- console UI, SQLite persistence, EDR state save;
- SIGHUP reload inside allowed paths, and rejection outside;
- static musl release binary;
- x86_64 and aarch64;
- kernels with Landlock ABI 1 and ABI 4 (Ubuntu 22.04 and 24.04 runners, or
  dedicated VMs);
- the systemd unit with `@sandbox` on a systemd host.

A normal startup with the sandbox active must not log any `EACCES` from a
configured path. A missing path is a test failure, not a warning to ignore.

## 12. Rollout

1. Land the core module and tests behind an unused API; report support from
   `--validate`.
2. Wire the proxy and console startup, with `sandbox.mode: auto` as the default.
3. Add `@sandbox` to both units and update the hardening checker.
4. Add the configuration reference, README, and development documentation.
5. Run the black-box, lab, ACME, and console suites with the sandbox both
   enabled and disabled.
6. Consider `require` as the recommended setting for new high-assurance
   installations; keep `auto` as the compatibility default.

Existing installations receive the new unit and the default `auto` behavior on
upgrade. `mode: off` is the escape hatch, but it requires a restart; a hot
reload cannot remove an already applied Landlock domain or seccomp filter.

## 13. Open decisions

- **AF_UNIX**: keep allowed for compatibility (this design), or add a deny mode
  for the static musl release after testing glibc/NSS behavior.
- **Network port rules**: Landlock ABI 4 port restrictions are deferred until
  the CI matrix includes a kernel that supports them.
- **Per-process state separation**: `/var/lib/kunato` currently mixes proxy and
  console state. Splitting the layout would make the profiles stronger.
- **Extra paths**: unusual CA or GeoIP locations are covered by environment and
  configuration paths derived at startup; an explicit opt-in extra path list is
  intentionally omitted until a real deployment needs it.
- **Relative path consistency**: only rules, overrides, GeoIP, and ASN paths
  resolve against the configuration directory today. The sandbox policy must
  mirror the current cwd-relative interpretation for TLS/ACME/console paths;
  normalizing all of them is a separate deployment-semantics change.
- **Strict allowlist**: a future high-assurance mode may replace the deny-list
  with a tested allowlist. It must not become the default without a complete
  test matrix.

## 14. Implementation status

The proxy and console startup paths, configuration schema, path policy,
Landlock ruleset, seccomp filters, reload preflight, systemd `@sandbox` group,
and unit tests are implemented. Manual smoke tests cover HTTP/1.1 proxying,
TLS and HTTP/2, HTTP/3 listening, console startup with SQLite, atomic rules
updates, native-root HTTPS fetches, `mode: off`, `mode: require`, and rejection
of a reload that adds `/tmp`.

The child-process denial tests, ABI 1 and ABI 4 kernels, aarch64, ACME issuance
and renewal, the full black-box and lab suites, and the shipped systemd unit on
a privileged host remain release-gate work. AF_UNIX and Landlock network-port
policy are still deferred as described in sections 5.3 and 8.
