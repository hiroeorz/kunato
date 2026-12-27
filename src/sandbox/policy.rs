//! Two-stage Landlock & seccomp policy derivation, deep path normalization,
//! and reload verification for `Proxy`, `Console`, `RulesUpdater`, and `Edr`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::acme::cache as acme_cache;
use crate::config::{SandboxInputs, SandboxMode, SandboxNetworkMode, SandboxSpec};

use super::SandboxError;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use super::landlock::{self, MAKE_REG, READ_DIR, READ_FILE, REMOVE_FILE, TRUNCATE, WRITE_FILE};
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use super::seccomp::SyscallProfile;

const MAX_PATH_ENTRIES: usize = 128;
const MAX_PORT_ENTRIES: usize = 64;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MAX_PROC_STATUS_BYTES: u64 = 64 * 1024;

/// Which Kunato command is being confined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Proxy,
    Console,
    RulesUpdater,
    Edr,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Console => "console",
            Self::RulesUpdater => "rules-updater",
            Self::Edr => "edr",
        }
    }
}

/// Summary counters exposed by `--validate` and startup structured logs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicySummary {
    pub read_dirs: usize,
    pub read_files: usize,
    pub write_dirs: usize,
    pub bind_tcp_ports: Vec<u16>,
    pub connect_tcp_ports: Vec<u16>,
    pub needs_dns: bool,
}

/// Filesystem path sets for a single Landlock layer.
#[derive(Debug, Clone, Default)]
pub(crate) struct PathSet {
    pub(crate) read_dirs: BTreeSet<PathBuf>,
    pub(crate) read_files: BTreeSet<PathBuf>,
    pub(crate) write_dirs: BTreeSet<PathBuf>,
    /// Writable directories to create before installing Landlock, mapped to
    /// their target Unix permission mode (`0o700`, or `0o750` for shared certs).
    pub(crate) create_write_dirs: BTreeMap<PathBuf, u32>,
}

impl PathSet {
    fn add_read_dir(&mut self, path: &Path, required: bool) -> Result<PathBuf, SandboxError> {
        let normalized = normalize_deep(path)?;
        match std::fs::metadata(&normalized) {
            Ok(metadata) if metadata.is_dir() => {
                self.read_dirs.insert(normalized.clone());
                Ok(normalized)
            }
            Ok(_) => Err(SandboxError::Policy(format!(
                "sandbox read path is not a directory: {}",
                normalized.display()
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                Ok(normalized)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(SandboxError::Policy(format!(
                    "required sandbox directory is missing: {}",
                    normalized.display()
                )))
            }
            Err(error) => Err(SandboxError::Setup(format!(
                "failed to inspect sandbox directory {}: {error}",
                normalized.display()
            ))),
        }
    }

    fn add_read_file(&mut self, path: &Path, required: bool) -> Result<PathBuf, SandboxError> {
        let normalized = normalize_deep(path)?;
        match std::fs::metadata(&normalized) {
            Ok(metadata) if metadata.is_dir() => Err(SandboxError::Policy(format!(
                "sandbox read file is a directory: {}",
                normalized.display()
            ))),
            Ok(_) => {
                self.read_files.insert(normalized.clone());
                Ok(normalized)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                Ok(normalized)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(SandboxError::Policy(format!(
                    "required sandbox file is missing: {}",
                    normalized.display()
                )))
            }
            Err(error) => Err(SandboxError::Setup(format!(
                "failed to inspect sandbox file {}: {error}",
                normalized.display()
            ))),
        }
    }

    fn add_write_dir(
        &mut self,
        path: &Path,
        create: bool,
        mode: u32,
    ) -> Result<PathBuf, SandboxError> {
        let normalized = normalize_deep(path)?;
        if normalized == Path::new("/") {
            return Err(SandboxError::Policy(
                "the filesystem root cannot be a sandbox write directory".to_owned(),
            ));
        }
        self.write_dirs.insert(normalized.clone());
        if create {
            self.create_write_dirs
                .entry(normalized.clone())
                .and_modify(|existing| *existing |= mode)
                .or_insert(mode);
        }
        Ok(normalized)
    }

    fn add_runtime_basics(&mut self) -> Result<(), SandboxError> {
        self.add_read_file(Path::new("/dev/urandom"), false)?;
        if cfg!(target_env = "gnu") {
            self.add_read_file(Path::new("/etc/ld.so.cache"), false)?;
            for path in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
                self.add_read_dir(Path::new(path), false)?;
            }
        }
        Ok(())
    }

    fn add_ca_roots(&mut self) -> Result<(), SandboxError> {
        self.add_read_file(Path::new("/etc/ssl/cert.pem"), false)?;
        for path in [
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "/etc/pki/ca-trust/extracted/pem",
            "/etc/pki/ca-trust/extracted/openssl",
            "/usr/share/ca-certificates",
            "/usr/local/share/ca-certificates",
            "/etc/ca-certificates/extracted",
            "/var/lib/ca-certificates/pem",
        ] {
            self.add_read_dir(Path::new(path), false)?;
        }
        if let Some(value) = std::env::var_os("SSL_CERT_FILE")
            && !value.is_empty()
        {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(SandboxError::Policy(format!(
                    "SSL_CERT_FILE must be absolute inside the sandbox: {}",
                    path.display()
                )));
            }
            self.add_read_file(&path, false)?;
        }
        if let Some(value) = std::env::var_os("SSL_CERT_DIR") {
            for path in std::env::split_paths(&value) {
                if path.as_os_str().is_empty() {
                    continue;
                }
                if !path.is_absolute() {
                    return Err(SandboxError::Policy(format!(
                        "SSL_CERT_DIR entries must be absolute inside the sandbox: {}",
                        path.display()
                    )));
                }
                self.add_read_dir(&path, false)?;
            }
        }
        Ok(())
    }

    fn add_resolver(&mut self) -> Result<(), SandboxError> {
        for path in [
            "/run/systemd/resolve",
            "/run/NetworkManager",
            "/run/resolvconf",
        ] {
            self.add_read_dir(Path::new(path), false)?;
        }
        for path in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/etc/host.conf",
        ] {
            self.add_read_file(Path::new(path), false)?;
        }
        Ok(())
    }

    fn ensure_bounded(&self) -> Result<(), SandboxError> {
        let count = self.read_dirs.len() + self.read_files.len() + self.write_dirs.len();
        if count > MAX_PATH_ENTRIES {
            return Err(SandboxError::Policy(format!(
                "sandbox policy has {count} paths; at most {MAX_PATH_ENTRIES} are supported"
            )));
        }
        Ok(())
    }

    /// Create exact missing writable directories (never falling back to an
    /// ancestor) and refresh `write_dirs` with their canonical paths so reload
    /// checks stay aligned even across multi-level symlinks.
    pub(crate) fn prepare_write_dirs(&mut self) -> Result<(), SandboxError> {
        let pending: Vec<PathBuf> = self.write_dirs.iter().cloned().collect();
        let mut canonical_dirs = BTreeSet::new();
        for path in pending {
            if path.exists() {
                if !path.is_dir() {
                    return Err(SandboxError::Policy(format!(
                        "sandbox write path is not a directory: {}",
                        path.display()
                    )));
                }
            } else {
                let Some(&mode) = self.create_write_dirs.get(&path) else {
                    return Err(SandboxError::Policy(format!(
                        "required sandbox write directory is missing: {}",
                        path.display()
                    )));
                };
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(mode);
                }
                builder.create(&path).map_err(|error| {
                    SandboxError::Setup(format!(
                        "failed to create sandbox write directory {}: {error}",
                        path.display()
                    ))
                })?;
            }
            canonical_dirs.insert(canonical_existing(&path)?);
        }
        self.write_dirs = canonical_dirs;
        Ok(())
    }

    pub(crate) fn refresh_canonical_existing(&mut self) -> Result<(), SandboxError> {
        self.read_dirs = self
            .read_dirs
            .iter()
            .map(|p| canonical_existing(p))
            .collect::<Result<BTreeSet<_>, _>>()?;
        self.read_files = self
            .read_files
            .iter()
            .map(|p| canonical_existing(p))
            .collect::<Result<BTreeSet<_>, _>>()?;
        self.write_dirs = self
            .write_dirs
            .iter()
            .map(|p| canonical_existing(p))
            .collect::<Result<BTreeSet<_>, _>>()?;
        Ok(())
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn to_landlock_rules(
        &self,
        handled_fs: u64,
    ) -> Result<Vec<landlock::PathRule>, SandboxError> {
        let read_directory = handled_fs & (READ_FILE | READ_DIR);
        let read_file = handled_fs & READ_FILE;
        // Single-directory atomic writes and SQLite rollback journals do not
        // need subdirectory creation/removal (`MAKE_DIR`/`REMOVE_DIR`) or
        // cross-directory renames (`REFER`).
        let write_directory =
            handled_fs & (READ_FILE | READ_DIR | WRITE_FILE | REMOVE_FILE | MAKE_REG | TRUNCATE);

        let mut merged: BTreeMap<PathBuf, (u64, bool)> = BTreeMap::new();
        for path in &self.read_dirs {
            let path = canonical_existing(path)?;
            let entry = merged.entry(path).or_insert((0, false));
            entry.0 |= read_directory;
            entry.1 = true;
        }
        for path in &self.read_files {
            let path = canonical_existing(path)?;
            let entry = merged.entry(path).or_insert((0, false));
            entry.0 |= read_file;
        }
        for path in &self.write_dirs {
            let path = canonical_existing(path)?;
            let entry = merged.entry(path).or_insert((0, false));
            entry.0 |= write_directory;
            entry.1 = true;
        }
        Ok(merged
            .into_iter()
            .filter(|(_, (access, _))| *access != 0)
            .map(|(path, (access, expect_dir))| landlock::PathRule {
                path,
                access,
                expect_dir,
            })
            .collect())
    }
}

/// Two-stage confinement plan built before entering Stage 1.
#[derive(Debug, Clone)]
pub struct SandboxPlan {
    pub(crate) profile: Profile,
    pub(crate) spec: SandboxSpec,
    pub(crate) stage1: PathSet,
    pub(crate) stage2: PathSet,
    pub(crate) bind_tcp_ports: BTreeSet<u16>,
    pub(crate) connect_tcp_ports: BTreeSet<u16>,
    pub(crate) needs_dns: bool,
    pub(crate) fs_write: bool,
    pub(crate) network: bool,
    pub(crate) accept: bool,
    pub(crate) fchown: bool,
}

impl SandboxPlan {
    /// Inert plan returned when `sandbox.mode == off` so callers never hit
    /// path normalization failures or directory creation side effects.
    pub fn disabled(profile: Profile, spec: SandboxSpec) -> Self {
        Self {
            profile,
            spec,
            stage1: PathSet::default(),
            stage2: PathSet::default(),
            bind_tcp_ports: BTreeSet::new(),
            connect_tcp_ports: BTreeSet::new(),
            needs_dns: false,
            fs_write: false,
            network: false,
            accept: false,
            fchown: false,
        }
    }

    /// Reverse-proxy profile (`kunato`).
    ///
    /// `rules_file` parent is **strictly read-only** because managed updates
    /// run in the separate `kunato update-rules` process. Manual TLS keys and
    /// CA trust stores are allowed only in Stage 1 and removed before Stage 2.
    pub fn for_proxy(inputs: &SandboxInputs) -> Result<Self, SandboxError> {
        if inputs.sandbox.mode == SandboxMode::Off {
            return Ok(Self::disabled(Profile::Proxy, inputs.sandbox));
        }
        let mut stage1 = PathSet::default();
        let mut stage2 = PathSet::default();
        stage1.add_runtime_basics()?;
        stage2.add_runtime_basics()?;

        // Config directory: include both the lexical parent (for symlink
        // replacement) and the canonical parent (when `kunato.yaml` itself is
        // a symlink into another directory).
        let lexical_config_dir = parent_dir(&inputs.config_file)?;
        stage1.add_read_dir(&lexical_config_dir, true)?;
        stage2.add_read_dir(&lexical_config_dir, true)?;
        if let Ok(canonical_cfg) = std::fs::canonicalize(&inputs.config_file)
            && let Ok(canonical_dir) = parent_dir(&canonical_cfg)
            && canonical_dir != lexical_config_dir
        {
            stage1.add_read_dir(&canonical_dir, true)?;
            stage2.add_read_dir(&canonical_dir, true)?;
        }

        // Managed rules directory is read-only for the proxy.
        if let Some(rules) = &inputs.rules_file {
            let parent = parent_dir(rules)?;
            stage1.add_read_dir(&parent, false)?;
            stage2.add_read_dir(&parent, false)?;
        }
        if let Some(overrides) = &inputs.overrides_file {
            let parent = parent_dir(overrides)?;
            stage1.add_read_dir(&parent, false)?;
            stage2.add_read_dir(&parent, false)?;
        }
        if let Some(database) = &inputs.geoip_database {
            let parent = parent_dir(database)?;
            stage1.add_read_dir(&parent, false)?;
            stage2.add_read_dir(&parent, false)?;
        }

        // Manual TLS material is loaded once synchronously during Stage 1.
        if let Some(tls) = &inputs.tls {
            for path in [tls.cert_file.as_ref(), tls.key_file.as_ref()]
                .into_iter()
                .flatten()
            {
                stage1.add_read_file(path, true)?;
            }
        }

        let mut connect_tcp_ports = BTreeSet::new();
        if let Some(port) = inputs.upstream_port {
            connect_tcp_ports.insert(port);
        }
        let mut needs_dns = inputs.upstream_needs_dns;
        let mut fs_write = false;

        if let Some(acme) = &inputs.acme {
            fs_write = true;
            let account = acme_cache::account_dir(&acme.cache_dir);
            let certs = acme_cache::certs_dir(&acme.cache_dir);
            let certs_mode = if acme.cert_share_mode { 0o750 } else { 0o700 };
            // Create certs before account when shared so a fresh parent dir is
            // traversable by the shared group while `account` stays 0700.
            stage1.add_write_dir(&certs, true, certs_mode)?;
            stage1.add_write_dir(&account, true, 0o700)?;
            stage2.add_write_dir(&certs, false, certs_mode)?;
            stage2.add_write_dir(&account, false, 0o700)?;
            stage1.add_ca_roots()?;
            connect_tcp_ports.extend(acme.connect_ports.iter().copied());
            needs_dns |= acme.needs_dns;
        }

        if needs_dns {
            // Landlock layers are intersected, so Stage 1 must be a superset of Stage 2.
            stage1.add_resolver()?;
            stage2.add_resolver()?;
            connect_tcp_ports.insert(53);
        }

        ensure_ports_bounded(&BTreeSet::new(), &connect_tcp_ports)?;
        stage1.ensure_bounded()?;
        stage2.ensure_bounded()?;

        Ok(Self {
            profile: Profile::Proxy,
            spec: inputs.sandbox,
            stage1,
            stage2,
            bind_tcp_ports: BTreeSet::new(),
            connect_tcp_ports,
            needs_dns,
            fs_write,
            network: true,
            accept: true,
            fchown: false,
        })
    }

    /// Monitoring-console profile (`kunato console`).
    ///
    /// One-shot resources (`kunato.yaml`, `console-token` parent, GeoIP/ASN
    /// files, and CA roots) are dropped in Stage 2. Only `console.storage_dir`
    /// and (when configured) the console TLS certificate parent remain open.
    pub fn for_console(inputs: &SandboxInputs, rdap_ports: &[u16]) -> Result<Self, SandboxError> {
        if inputs.sandbox.mode == SandboxMode::Off {
            return Ok(Self::disabled(Profile::Console, inputs.sandbox));
        }
        let mut stage1 = PathSet::default();
        let mut stage2 = PathSet::default();
        stage1.add_runtime_basics()?;
        stage2.add_runtime_basics()?;

        stage1.add_read_file(&inputs.config_file, true)?;

        let storage = normalize_deep(&inputs.console.storage_dir)?;
        stage1.add_write_dir(&storage, true, 0o700)?;
        stage2.add_write_dir(&storage, false, 0o700)?;

        if let Some(token) = &inputs.console.auth_token_file {
            let token_exists = std::fs::symlink_metadata(token).is_ok();
            if token_exists {
                // Existing token is read once in Stage 1; never expose its parent directory.
                stage1.add_read_file(token, true)?;
            } else {
                let parent = normalize_deep(&parent_dir(token)?)?;
                let under_storage = parent == storage || parent.starts_with(&storage);
                if under_storage {
                    stage1.add_write_dir(&parent, true, 0o700)?;
                } else {
                    // External directory must already exist; write access is
                    // removed right after Stage 1 creates the token.
                    stage1.add_write_dir(&parent, false, 0o700)?;
                }
            }
        }

        // Console TLS reloads renewed certificates on disk at runtime.
        if let Some(tls) = &inputs.console.tls {
            for path in [tls.cert_file.as_ref(), tls.key_file.as_ref()]
                .into_iter()
                .flatten()
            {
                let parent = parent_dir(path)?;
                stage1.add_read_dir(&parent, true)?;
                stage2.add_read_dir(&parent, true)?;
            }
        }

        if let Some(database) = &inputs.geoip_database {
            stage1.add_read_file(database, false)?;
        }
        if let Some(database) = &inputs.console.asn_database {
            stage1.add_read_file(database, false)?;
        }

        let mut bind_tcp_ports = BTreeSet::new();
        let mut connect_tcp_ports = BTreeSet::new();
        connect_tcp_ports.insert(inputs.console.source_port);

        let needs_dns = inputs.console.rdap_enabled;
        if inputs.console.rdap_enabled {
            stage1.add_ca_roots()?;
            stage1.add_resolver()?;
            stage2.add_resolver()?;
            // `src/console/rdap.rs` binds IPv4 ephemeral port 0 on fallback.
            // `listen(2)` is blocked by seccomp so this cannot open a server.
            bind_tcp_ports.insert(0);
            connect_tcp_ports.extend(rdap_ports.iter().copied());
            connect_tcp_ports.insert(53);
        }

        ensure_ports_bounded(&bind_tcp_ports, &connect_tcp_ports)?;
        stage1.ensure_bounded()?;
        stage2.ensure_bounded()?;

        Ok(Self {
            profile: Profile::Console,
            spec: inputs.sandbox,
            stage1,
            stage2,
            bind_tcp_ports,
            connect_tcp_ports,
            needs_dns,
            fs_write: true,
            network: true,
            accept: true,
            fchown: false,
        })
    }

    /// Managed-rules updater profile (`kunato update-rules`).
    pub fn for_rules_updater(inputs: &SandboxInputs, is_root: bool) -> Result<Self, SandboxError> {
        if inputs.sandbox.mode == SandboxMode::Off {
            return Ok(Self::disabled(Profile::RulesUpdater, inputs.sandbox));
        }
        let mut stage1 = PathSet::default();
        let mut stage2 = PathSet::default();
        stage1.add_runtime_basics()?;
        stage2.add_runtime_basics()?;

        // Both stages read the main config and overrides to validate downloaded
        // rules against the full site configuration before atomic installation.
        stage1.add_read_file(&inputs.config_file, true)?;
        stage2.add_read_file(&inputs.config_file, true)?;
        if let Some(overrides) = &inputs.overrides_file {
            stage1.add_read_file(overrides, false)?;
            stage2.add_read_file(overrides, false)?;
        }
        if let Some(database) = &inputs.geoip_database {
            stage1.add_read_file(database, false)?;
            stage2.add_read_file(database, false)?;
        }
        if let Some(rules) = &inputs.rules_file {
            let parent = parent_dir(rules)?;
            stage1.add_write_dir(&parent, true, 0o750)?;
            stage2.add_write_dir(&parent, false, 0o750)?;
        }
        if inputs.rules_update.needs_tls_roots {
            stage1.add_ca_roots()?;
        }

        let mut connect_tcp_ports: BTreeSet<u16> =
            inputs.rules_update.connect_ports.iter().copied().collect();
        let needs_dns = inputs.rules_update.needs_dns;
        if needs_dns {
            // Landlock layers are intersected, so Stage 1 must be a superset of Stage 2.
            stage1.add_resolver()?;
            stage2.add_resolver()?;
            connect_tcp_ports.insert(53);
        }

        ensure_ports_bounded(&BTreeSet::new(), &connect_tcp_ports)?;
        stage1.ensure_bounded()?;
        stage2.ensure_bounded()?;

        Ok(Self {
            profile: Profile::RulesUpdater,
            spec: inputs.sandbox,
            stage1,
            stage2,
            bind_tcp_ports: BTreeSet::new(),
            connect_tcp_ports,
            needs_dns,
            fs_write: true,
            network: true,
            accept: false,
            fchown: is_root,
        })
    }

    /// Offline EDR analysis profile (`kunato edr`): read-only SQLite file, zero network.
    pub fn for_edr(database: &Path, spec: SandboxSpec) -> Result<Self, SandboxError> {
        if spec.mode == SandboxMode::Off {
            return Ok(Self::disabled(Profile::Edr, spec));
        }
        let mut stage1 = PathSet::default();
        let mut stage2 = PathSet::default();
        stage1.add_runtime_basics()?;
        stage2.add_runtime_basics()?;

        let abs = std::path::absolute(database).map_err(|error| {
            SandboxError::Setup(format!(
                "failed to make database path absolute ({}): {error}",
                database.display()
            ))
        })?;
        stage1.add_read_file(&abs, true)?;
        stage2.add_read_file(&abs, true)?;

        stage1.ensure_bounded()?;
        stage2.ensure_bounded()?;

        Ok(Self {
            profile: Profile::Edr,
            spec,
            stage1,
            stage2,
            bind_tcp_ports: BTreeSet::new(),
            connect_tcp_ports: BTreeSet::new(),
            needs_dns: false,
            fs_write: false,
            network: false,
            accept: false,
            fchown: false,
        })
    }

    pub fn stage2_summary(&self) -> PolicySummary {
        PolicySummary {
            read_dirs: self.stage2.read_dirs.len(),
            read_files: self.stage2.read_files.len(),
            write_dirs: self.stage2.write_dirs.len(),
            bind_tcp_ports: self.bind_tcp_ports.iter().copied().collect(),
            connect_tcp_ports: self.connect_tcp_ports.iter().copied().collect(),
            needs_dns: self.needs_dns,
        }
    }

    pub(crate) fn enforce_net(&self) -> bool {
        self.spec.network != SandboxNetworkMode::Off
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn syscall_profile(&self) -> SyscallProfile {
        SyscallProfile {
            network: self.network,
            accept: self.accept,
            fs_write: self.fs_write,
            fchown: self.fchown,
            allow_unix_socket: !cfg!(target_env = "musl"),
        }
    }
}

/// Immutable snapshot of the active Stage 2 confinement used to preflight hot
/// configuration reloads inside `lock_reload()`.
#[derive(Debug, Clone)]
pub struct ActiveSandbox {
    spec: SandboxSpec,
    landlock_active: bool,
    landlock_net_active: bool,
    needs_dns: bool,
    read_dirs: BTreeSet<PathBuf>,
    read_files: BTreeSet<PathBuf>,
    write_dirs: BTreeSet<PathBuf>,
    connect_tcp_ports: BTreeSet<u16>,
}

impl ActiveSandbox {
    pub(crate) fn from_stage2(
        plan: &SandboxPlan,
        landlock_active: bool,
        landlock_net_active: bool,
    ) -> Self {
        Self {
            spec: plan.spec,
            landlock_active,
            landlock_net_active,
            needs_dns: plan.needs_dns,
            read_dirs: plan.stage2.read_dirs.clone(),
            read_files: plan.stage2.read_files.clone(),
            write_dirs: plan.stage2.write_dirs.clone(),
            connect_tcp_ports: plan.connect_tcp_ports.clone(),
        }
    }

    pub fn inactive(spec: SandboxSpec) -> Self {
        Self {
            spec,
            landlock_active: false,
            landlock_net_active: false,
            needs_dns: false,
            read_dirs: BTreeSet::new(),
            read_files: BTreeSet::new(),
            write_dirs: BTreeSet::new(),
            connect_tcp_ports: BTreeSet::new(),
        }
    }

    /// Verify that a proxy reload candidate fits inside the active Stage 2
    /// Landlock domain. Restart-only `tls` changes are intentionally skipped
    /// here because `watcher` already warns and preserves the active TLS
    /// listener, so preparing a new certificate path never blocks urgent WAF
    /// rule updates.
    pub fn check_proxy_reload(&self, candidate: &SandboxInputs) -> Result<(), SandboxError> {
        if self.spec != candidate.sandbox {
            return Err(SandboxError::Policy(format!(
                "sandbox settings changed (mode: `{}` -> `{}`, network: `{}` -> `{}`, seccomp: `{}` -> `{}`); restart required",
                self.spec.mode.as_str(),
                candidate.sandbox.mode.as_str(),
                self.spec.network.as_str(),
                candidate.sandbox.network.as_str(),
                self.spec.seccomp.as_str(),
                candidate.sandbox.seccomp.as_str(),
            )));
        }
        if !self.landlock_active {
            return Ok(());
        }

        let lexical_config_dir = normalize_deep(&parent_dir(&candidate.config_file)?)?;
        if !self.covers_read_dir(&lexical_config_dir) {
            return Err(SandboxError::Policy(format!(
                "reload adds config directory outside the active sandbox: {}; restart required",
                lexical_config_dir.display()
            )));
        }
        if let Ok(canonical_cfg) = std::fs::canonicalize(&candidate.config_file)
            && let Ok(canonical_dir) = parent_dir(&canonical_cfg)
            && !self.covers_read_dir(&canonical_dir)
        {
            return Err(SandboxError::Policy(format!(
                "reload config symlink points outside the active sandbox: {}; restart required",
                canonical_dir.display()
            )));
        }

        // Check every requested reloadable directory even when it does not
        // exist on disk yet, so adding a nonexistent external path never
        // silently bypasses the preflight.
        for (label, file) in [
            ("rules_file", candidate.rules_file.as_deref()),
            ("overrides_file", candidate.overrides_file.as_deref()),
            ("geoip.database", candidate.geoip_database.as_deref()),
        ] {
            let Some(file) = file else {
                continue;
            };
            let parent = normalize_deep(&parent_dir(file)?)?;
            if !self.covers_read_dir(&parent) {
                return Err(SandboxError::Policy(format!(
                    "reload moves `{label}` directory outside the active sandbox: {}; restart required",
                    parent.display()
                )));
            }
            if let Ok(canonical_file) = std::fs::canonicalize(file) {
                if !self.covers_read_file(&canonical_file) {
                    return Err(SandboxError::Policy(format!(
                        "reload `{label}` symlink points outside the active sandbox: {}; restart required",
                        canonical_file.display()
                    )));
                }
            } else if let Ok(meta) = std::fs::symlink_metadata(file)
                && meta.file_type().is_symlink()
            {
                let resolved = normalize_deep(file)?;
                if !self.covers_read_file(&resolved) {
                    return Err(SandboxError::Policy(format!(
                        "reload `{label}` symlink points outside the active sandbox: {}; restart required",
                        resolved.display()
                    )));
                }
            }
        }

        if candidate.upstream_needs_dns && !self.needs_dns {
            return Err(SandboxError::Policy(
                "reload switches `upstream` from an IP literal to a hostname while DNS resolver paths are excluded from the active sandbox; restart required".to_owned(),
            ));
        }

        if self.landlock_net_active
            && let Some(port) = candidate.upstream_port
            && !self.connect_tcp_ports.contains(&port)
        {
            return Err(SandboxError::Policy(format!(
                "reload changes `upstream` port to {port}, outside the active Landlock TCP allowlist; restart required"
            )));
        }

        Ok(())
    }

    pub fn covers_read_dir(&self, path: &Path) -> bool {
        self.read_dirs
            .iter()
            .chain(self.write_dirs.iter())
            .any(|allowed| path == allowed || path.starts_with(allowed))
    }

    pub fn covers_read_file(&self, path: &Path) -> bool {
        self.read_files.contains(path) || self.covers_read_dir(path)
    }

    pub fn covers_write_dir(&self, path: &Path) -> bool {
        self.write_dirs
            .iter()
            .any(|allowed| path == allowed || path.starts_with(allowed))
    }
}

fn ensure_ports_bounded(bind: &BTreeSet<u16>, connect: &BTreeSet<u16>) -> Result<(), SandboxError> {
    let count = bind.len() + connect.len();
    if count > MAX_PORT_ENTRIES {
        return Err(SandboxError::Policy(format!(
            "sandbox policy has {count} TCP port rules; at most {MAX_PORT_ENTRIES} are supported"
        )));
    }
    Ok(())
}

fn parent_dir(path: &Path) -> Result<PathBuf, SandboxError> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            SandboxError::Policy(format!(
                "sandbox path has no parent directory: {}",
                path.display()
            ))
        })
}

/// Normalize a path matching Linux kernel symlink semantics: resolve existing
/// prefixes and symlinks left-to-right BEFORE folding `..`, while preserving
/// nonexistent tail components and rejecting traversal past `/` or the root
/// directory `"/"`.
pub(crate) fn normalize_deep(path: &Path) -> Result<PathBuf, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::Policy(
            "empty path in sandbox policy".to_owned(),
        ));
    }
    let absolute = std::path::absolute(path).map_err(|error| {
        SandboxError::Setup(format!(
            "failed to make sandbox path absolute ({}): {error}",
            path.display()
        ))
    })?;

    const MAX_SYMLINK_DEPTH: usize = 40;
    let mut pending: std::collections::VecDeque<std::ffi::OsString> =
        std::collections::VecDeque::new();
    let mut saw_root = false;
    for component in absolute.components() {
        match component {
            Component::RootDir => saw_root = true,
            Component::CurDir => {}
            Component::ParentDir => pending.push_back(std::ffi::OsString::from("..")),
            Component::Normal(part) => pending.push_back(part.to_os_string()),
            Component::Prefix(_) => {}
        }
    }
    if !saw_root {
        return Err(SandboxError::Policy(
            "the filesystem root cannot be granted".to_owned(),
        ));
    }

    let mut current = PathBuf::from("/");
    let mut symlinks_followed = 0usize;
    while let Some(part) = pending.pop_front() {
        if part == ".." {
            if !current.pop() {
                return Err(SandboxError::Policy(format!(
                    "sandbox path traverses above root: {}",
                    path.display()
                )));
            }
            if current.as_os_str().is_empty() {
                current.push("/");
            }
            continue;
        }
        current.push(&part);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                symlinks_followed += 1;
                if symlinks_followed > MAX_SYMLINK_DEPTH {
                    return Err(SandboxError::Policy(format!(
                        "sandbox path exceeds symlink resolution depth: {}",
                        path.display()
                    )));
                }
                let target = std::fs::read_link(&current).map_err(|error| {
                    SandboxError::Setup(format!(
                        "failed to read symlink {}: {error}",
                        current.display()
                    ))
                })?;
                current.pop();
                if target.is_absolute() {
                    current = PathBuf::from("/");
                }
                let mut target_parts = Vec::new();
                for comp in target.components() {
                    match comp {
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                        Component::ParentDir => {
                            target_parts.push(std::ffi::OsString::from(".."));
                        }
                        Component::Normal(seg) => target_parts.push(seg.to_os_string()),
                    }
                }
                for seg in target_parts.into_iter().rev() {
                    pending.push_front(seg);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }

    if current == Path::new("/") {
        return Err(SandboxError::Policy(
            "the filesystem root cannot be granted".to_owned(),
        ));
    }
    Ok(current)
}

fn canonical_existing(path: &Path) -> Result<PathBuf, SandboxError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        SandboxError::Setup(format!(
            "sandbox path disappeared after preparation ({}): {error}",
            path.display()
        ))
    })?;
    if canonical == Path::new("/") {
        return Err(SandboxError::Policy(
            "the filesystem root cannot be granted".to_owned(),
        ));
    }
    Ok(canonical)
}

/// Pre-opened `/proc/self/status` handle captured before Stage 1 Landlock so
/// Stage 2 can re-verify the single-thread invariant without exposing `/proc`
/// inside the Landlock ruleset.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) struct ThreadCountProbe {
    status_file: Result<std::fs::File, String>,
    warned: bool,
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
impl ThreadCountProbe {
    pub(crate) fn open() -> Self {
        let status_file = std::fs::File::open("/proc/self/status")
            .map_err(|err| format!("/proc/self/status: {err}"));
        Self {
            status_file,
            warned: false,
        }
    }

    /// Verify `Threads == 1` before Stage 1 Landlock is installed, falling back
    /// to counting `/proc/self/task` if `/proc/self/status` could not be opened.
    pub(crate) fn assert_single_thread_before_landlock(
        &mut self,
        mode: SandboxMode,
    ) -> Result<(), SandboxError> {
        let count = match self.status_file {
            Ok(ref mut file) => read_threads_from_status_file(file),
            Err(ref status_err) => {
                count_proc_self_task().map_err(|dir_err| format!("{dir_err}; {status_err}"))
            }
        };
        self.check_count(count, mode)
    }

    /// Re-verify `Threads == 1` after Stage 1 Landlock is already active by
    /// rewinding and reading the pre-opened `/proc/self/status` descriptor.
    pub(crate) fn assert_single_thread_locked(
        &mut self,
        mode: SandboxMode,
    ) -> Result<(), SandboxError> {
        let count = match self.status_file {
            Ok(ref mut file) => read_threads_from_status_file(file),
            Err(ref status_err) => Err(status_err.clone()),
        };
        self.check_count(count, mode)
    }

    fn check_count(
        &mut self,
        count: Result<usize, String>,
        mode: SandboxMode,
    ) -> Result<(), SandboxError> {
        match count {
            Ok(1) => Ok(()),
            Ok(threads) => Err(SandboxError::Setup(format!(
                "refusing to install Landlock with {threads} existing threads; apply the sandbox before creating the runtime"
            ))),
            Err(reason) if mode == SandboxMode::Require => Err(SandboxError::Setup(format!(
                "cannot verify single-thread invariant in `require` mode: {reason}"
            ))),
            Err(reason) => {
                if !self.warned {
                    self.warned = true;
                    tracing::warn!(
                        error = %reason,
                        "cannot verify the thread count before Landlock; /proc is unavailable"
                    );
                }
                Ok(())
            }
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn read_threads_from_status_file(file: &mut std::fs::File) -> Result<usize, String> {
    use std::io::{Read, Seek, SeekFrom};

    file.seek(SeekFrom::Start(0))
        .map_err(|err| format!("/proc/self/status seek error: {err}"))?;
    let mut status = String::new();
    file.by_ref()
        .take(MAX_PROC_STATUS_BYTES)
        .read_to_string(&mut status)
        .map_err(|err| format!("/proc/self/status: {err}"))?;
    parse_proc_status_threads(&status)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn count_proc_self_task() -> Result<usize, String> {
    let entries =
        std::fs::read_dir("/proc/self/task").map_err(|err| format!("/proc/self/task: {err}"))?;
    let mut count = 0usize;
    for entry in entries {
        entry.map_err(|err| format!("/proc/self/task entry error: {err}"))?;
        count += 1;
    }
    Ok(count)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn parse_proc_status_threads(status: &str) -> Result<usize, String> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            return rest
                .trim()
                .parse::<usize>()
                .map_err(|parse_err| format!("invalid Threads line: {parse_err}"));
        }
    }
    Err("/proc/self/status lacks Threads:".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        AcmeInputs, ConsoleInputs, PreparedSpec, RulesUpdateInputs, SandboxSeccompMode, TlsPaths,
    };

    fn base_inputs(dir: &Path) -> SandboxInputs {
        let config_file = dir.join("kunato.yaml");
        std::fs::write(&config_file, "categories: []\n").expect("write config");
        SandboxInputs {
            config_file,
            rules_file: None,
            overrides_file: None,
            rules_update: RulesUpdateInputs {
                enabled: false,
                connect_ports: Vec::new(),
                needs_dns: false,
                needs_tls_roots: false,
            },
            upstream_port: Some(3000),
            upstream_needs_dns: false,
            tls: None,
            acme: None,
            geoip_database: None,
            console: ConsoleInputs {
                enabled: true,
                admin_enabled: true,
                source_port: 9091,
                storage_dir: dir.join("console"),
                auth_token_file: None,
                tls: None,
                asn_database: None,
                rdap_enabled: false,
            },
            sandbox: SandboxSpec::default(),
        }
    }

    #[test]
    fn default_host_layout_isolates_proxy_and_console() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = dir.path().join("kunato.yaml");
        let rules_dir = dir.path().join("var/rules");
        let acme_dir = dir.path().join("var/acme");
        let console_dir = dir.path().join("var/console");
        std::fs::create_dir_all(&rules_dir).expect("rules dir");
        std::fs::create_dir_all(acme_cache::certs_dir(&acme_dir)).expect("acme certs");
        std::fs::create_dir_all(acme_cache::account_dir(&acme_dir)).expect("acme account");
        std::fs::create_dir_all(&console_dir).expect("console dir");
        let token = dir.path().join("console-token");
        std::fs::write(&token, "a".repeat(64)).expect("token");

        std::fs::write(
            &cfg,
            format!(
                "host: example.com\n\
                 upstream: http://127.0.0.1:3000\n\
                 rules_file: {}\n\
                 tls:\n  acme:\n    enabled: true\n    cache_dir: {}\n\
                 console:\n  enabled: true\n  listen: 0.0.0.0:9090\n  allowed_clients: [127.0.0.1/32]\n  storage_dir: {}\n  auth:\n    enabled: true\n    token_file: {}\n",
                rules_dir.join("rules.yaml").display(),
                acme_dir.display(),
                console_dir.display(),
                token.display(),
            ),
        )
        .expect("write config");

        let prepared = PreparedSpec::read(&cfg).expect("read");
        let inputs = prepared.sandbox_inputs().expect("inputs");

        let proxy = SandboxPlan::for_proxy(&inputs).expect("proxy plan");
        let canon_rules = std::fs::canonicalize(&rules_dir).expect("canon rules");
        let canon_console = std::fs::canonicalize(&console_dir).expect("canon console");
        assert!(proxy.stage2.read_dirs.contains(&canon_rules));
        assert!(!proxy.stage2.write_dirs.contains(&canon_rules));
        assert!(!proxy.stage2.read_dirs.contains(&canon_console));
        assert!(!proxy.stage2.write_dirs.contains(&canon_console));

        let console = SandboxPlan::for_console(&inputs, &[443]).expect("console plan");
        let canon_cfg_dir = std::fs::canonicalize(dir.path()).expect("canon cfg dir");
        let canon_account =
            std::fs::canonicalize(acme_cache::account_dir(&acme_dir)).expect("canon account");
        let canon_certs =
            std::fs::canonicalize(acme_cache::certs_dir(&acme_dir)).expect("canon certs");
        // Console gets `certs/` read-only, never `account/` and never `rules/`.
        assert!(console.stage2.read_dirs.contains(&canon_certs));
        assert!(!console.stage2.read_dirs.contains(&canon_account));
        assert!(!console.stage2.read_dirs.contains(&canon_rules));
        // Pre-existing external `console-token` never opens its parent dir!
        assert!(!console.stage1.write_dirs.contains(&canon_cfg_dir));
        assert!(!console.stage1.read_dirs.contains(&canon_cfg_dir));
        assert!(
            console
                .stage1
                .read_files
                .contains(&std::fs::canonicalize(&token).expect("canon token"))
        );
        // Stage 2 drops `kunato.yaml` and `console-token` completely.
        assert!(console.stage2.read_files.iter().all(|p| p != &token));
        assert!(
            console
                .stage2
                .read_files
                .iter()
                .all(|p| p != &std::fs::canonicalize(&cfg).expect("canon cfg"))
        );
    }

    #[test]
    fn manual_tls_key_is_dropped_from_proxy_stage2() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tls_dir = dir.path().join("tls");
        std::fs::create_dir_all(&tls_dir).expect("tls dir");
        let cert = tls_dir.join("cert.pem");
        let key = tls_dir.join("key.pem");
        std::fs::write(&cert, "cert").expect("cert");
        std::fs::write(&key, "key").expect("key");

        let mut inputs = base_inputs(dir.path());
        inputs.tls = Some(TlsPaths {
            cert_file: Some(cert.clone()),
            key_file: Some(key.clone()),
        });
        let plan = SandboxPlan::for_proxy(&inputs).expect("proxy");
        let canon_key = std::fs::canonicalize(&key).expect("canon key");
        assert!(plan.stage1.read_files.contains(&canon_key));
        assert!(!plan.stage2.read_files.contains(&canon_key));
        assert!(plan.stage2.write_dirs.is_empty());
        assert!(!plan.fs_write);
        assert!(!plan.needs_dns);
    }

    #[test]
    fn normalize_deep_resolves_dotdot_and_multi_level_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).expect("real");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        // Multi-level nonexistent child beneath a symlinked parent.
        let deep = link.join("a/b/../c/acme");
        let resolved = normalize_deep(&deep).expect("resolve");
        assert_eq!(
            resolved,
            std::fs::canonicalize(&real)
                .expect("canon")
                .join("a/c/acme")
        );

        // Symlink to `/` is rejected.
        let root_link = dir.path().join("root");
        std::os::unix::fs::symlink("/", &root_link).expect("root symlink");
        assert!(normalize_deep(&root_link).is_err());

        // Traversal above `/` is rejected.
        assert!(normalize_deep(Path::new("/a/../../b")).is_err());
    }

    #[test]
    fn reload_succeeds_after_creating_nested_write_dir_under_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).expect("real");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let mut inputs = base_inputs(dir.path());
        inputs.acme = Some(AcmeInputs {
            cache_dir: link.join("nested/deep/acme"),
            cert_share_mode: false,
            connect_ports: vec![443],
            needs_dns: true,
        });
        let mut plan = SandboxPlan::for_proxy(&inputs).expect("plan");
        plan.stage1.prepare_write_dirs().expect("prepare stage1");
        plan.stage2
            .refresh_canonical_existing()
            .expect("refresh stage2");
        let active = ActiveSandbox::from_stage2(&plan, true, true);
        let canon_account = std::fs::canonicalize(real.join("nested/deep/acme/account"))
            .expect("canonical account");
        assert!(active.covers_write_dir(&canon_account));
        active
            .check_proxy_reload(&inputs)
            .expect("reload after creation must succeed");
    }

    #[test]
    fn reload_checks_ports_nonexistent_dirs_dns_mode_and_ignores_tls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let initial = base_inputs(dir.path());
        let plan = SandboxPlan::for_proxy(&initial).expect("plan");
        let active = ActiveSandbox::from_stage2(&plan, true, true);

        // Changing restart-only TLS paths must NOT block rule reloads.
        let mut tls_changed = initial.clone();
        tls_changed.tls = Some(TlsPaths {
            cert_file: Some(PathBuf::from("/etc/other-tls/cert.pem")),
            key_file: Some(PathBuf::from("/etc/other-tls/key.pem")),
        });
        active
            .check_proxy_reload(&tls_changed)
            .expect("TLS changes are restart-only and must not block reloads");

        // Adding a nonexistent external overrides directory MUST be rejected.
        let mut outside_missing = initial.clone();
        outside_missing.overrides_file =
            Some(PathBuf::from("/nonexistent-sandbox-dir/overrides.yaml"));
        assert!(active.check_proxy_reload(&outside_missing).is_err());

        // Switching upstream to a different port MUST be rejected under ABI 4.
        let mut new_port = initial.clone();
        new_port.upstream_port = Some(8080);
        assert!(active.check_proxy_reload(&new_port).is_err());

        // Switching upstream from IP literal to hostname MUST be rejected.
        let mut hostname = initial.clone();
        hostname.upstream_needs_dns = true;
        assert!(active.check_proxy_reload(&hostname).is_err());

        // Changing sandbox settings MUST be rejected.
        let mut mode_change = initial;
        mode_change.sandbox.seccomp = SandboxSeccompMode::Allowlist;
        assert!(active.check_proxy_reload(&mode_change).is_err());
    }

    #[test]
    fn covers_read_dir_does_not_match_read_file_entries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("only-a-file");
        std::fs::write(&file, "x").expect("write");
        let mut active = ActiveSandbox::inactive(SandboxSpec::default());
        active.read_files.insert(file.clone());
        assert!(active.covers_read_file(&file));
        assert!(!active.covers_read_dir(&file));
    }

    #[test]
    fn off_mode_ignores_relative_paths_and_allows_path_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut inputs = base_inputs(dir.path());
        inputs.sandbox.mode = SandboxMode::Off;
        let plan = SandboxPlan::for_proxy(&inputs).expect("off plan");
        let active = ActiveSandbox::from_stage2(&plan, false, false);
        let mut moved = inputs.clone();
        moved.overrides_file = Some(PathBuf::from("/tmp/anywhere/overrides.yaml"));
        active
            .check_proxy_reload(&moved)
            .expect("inactive Landlock must allow path reloads");

        let mut reenabled = inputs;
        reenabled.sandbox.mode = SandboxMode::Require;
        assert!(active.check_proxy_reload(&reenabled).is_err());
    }

    #[test]
    fn stage2_is_always_a_subset_of_stage1() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("history.sqlite3");
        std::fs::write(&db, "db").expect("db");
        let mut inputs = base_inputs(dir.path());
        inputs.upstream_needs_dns = true;
        inputs.console.rdap_enabled = true;
        inputs.rules_file = Some(dir.path().join("rules/rules.yaml"));
        inputs.rules_update = RulesUpdateInputs {
            enabled: true,
            connect_ports: vec![443],
            needs_dns: true,
            needs_tls_roots: true,
        };
        inputs.acme = Some(AcmeInputs {
            cache_dir: dir.path().join("acme"),
            cert_share_mode: false,
            connect_ports: vec![443],
            needs_dns: true,
        });
        let plans = [
            SandboxPlan::for_proxy(&inputs).expect("proxy"),
            SandboxPlan::for_console(&inputs, &[443]).expect("console"),
            SandboxPlan::for_rules_updater(&inputs, false).expect("updater"),
            SandboxPlan::for_edr(&db, SandboxSpec::default()).expect("edr"),
        ];
        for plan in plans {
            assert!(
                plan.stage2.read_dirs.is_subset(&plan.stage1.read_dirs),
                "{:?}: stage2 read_dirs must be a subset of stage1",
                plan.profile
            );
            assert!(
                plan.stage2.read_files.is_subset(&plan.stage1.read_files),
                "{:?}: stage2 read_files must be a subset of stage1",
                plan.profile
            );
            assert!(
                plan.stage2.write_dirs.is_subset(&plan.stage1.write_dirs),
                "{:?}: stage2 write_dirs must be a subset of stage1",
                plan.profile
            );
        }
    }

    #[test]
    fn console_with_rdap_grants_ephemeral_bind_port_zero() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut inputs = base_inputs(dir.path());
        inputs.console.rdap_enabled = true;
        let plan = SandboxPlan::for_console(&inputs, &[443, 8443]).expect("console");
        assert!(plan.bind_tcp_ports.contains(&0));
        assert!(plan.connect_tcp_ports.contains(&9091));
        assert!(plan.connect_tcp_ports.contains(&443));
        assert!(plan.connect_tcp_ports.contains(&8443));
        assert!(plan.connect_tcp_ports.contains(&53));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn parse_proc_status_threads_handles_valid_and_invalid_inputs() {
        assert_eq!(
            parse_proc_status_threads("Name:\tkunato\nThreads:\t1\nSigQ:\t0/100\n").unwrap(),
            1
        );
        assert_eq!(parse_proc_status_threads("Threads:   4\n").unwrap(), 4);
        assert!(parse_proc_status_threads("Name:\tkunato\n").is_err());
        assert!(parse_proc_status_threads("Threads:\tnot-a-number\n").is_err());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn thread_count_probe_fails_closed_in_require_and_warns_once_in_auto() {
        let mut probe = ThreadCountProbe {
            status_file: Err("/proc/self/status: synthetic error".to_owned()),
            warned: false,
        };
        let err = probe
            .assert_single_thread_locked(SandboxMode::Require)
            .expect_err("require mode must fail closed when /proc is unavailable");
        assert!(err.to_string().contains("synthetic error"));
        assert!(!probe.warned);

        probe
            .assert_single_thread_locked(SandboxMode::Auto)
            .expect("auto mode warns and continues");
        assert!(probe.warned);
        probe
            .assert_single_thread_locked(SandboxMode::Auto)
            .expect("auto mode stays non-fatal on second check");
    }

    #[cfg(unix)]
    #[test]
    fn normalize_deep_resolves_symlinks_before_parent_traversal() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let deep = dir.path().join("real").join("deep").join("v1");
        let entry_dir = dir.path().join("entry");
        std::fs::create_dir_all(&deep).expect("create deep");
        std::fs::create_dir_all(&entry_dir).expect("create entry");
        let link = entry_dir.join("link");
        symlink(&deep, &link).expect("symlink");

        // Kernel resolves `entry/link/../..` to `real`, NOT `dir`.
        let traversed = link.join("..").join("..").join("cfg.yaml");
        let resolved = normalize_deep(&traversed).expect("normalize");
        let expected = std::fs::canonicalize(dir.path().join("real"))
            .expect("canonical")
            .join("cfg.yaml");
        assert_eq!(
            resolved, expected,
            "normalize_deep must dereference symlinks before folding `..`"
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_proxy_reload_rejects_leaf_symlinks_outside_sandbox() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let allowed_dir = dir.path().join("allowed");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&allowed_dir).expect("allowed");
        std::fs::create_dir_all(&outside_dir).expect("outside");
        let config_file = allowed_dir.join("kunato.yaml");
        let rules_link = allowed_dir.join("rules.yaml");
        let secret_rules = outside_dir.join("secret.yaml");
        std::fs::write(&config_file, "listen: 127.0.0.1:0\n").expect("cfg");
        std::fs::write(&secret_rules, "categories: []\n").expect("secret");
        symlink(&secret_rules, &rules_link).expect("symlink");

        let mut inputs = base_inputs(&allowed_dir);
        inputs.config_file = config_file;
        inputs.rules_file = Some(rules_link);

        let canonical_allowed = std::fs::canonicalize(&allowed_dir).expect("canonical");
        let mut read_dirs = BTreeSet::new();
        read_dirs.insert(canonical_allowed);
        let active = ActiveSandbox {
            spec: inputs.sandbox,
            landlock_active: true,
            landlock_net_active: false,
            read_dirs,
            read_files: BTreeSet::new(),
            write_dirs: BTreeSet::new(),
            connect_tcp_ports: BTreeSet::new(),
            needs_dns: false,
        };
        let err = active
            .check_proxy_reload(&inputs)
            .expect_err("leaf symlink pointing outside active sandbox must fail reload preflight");
        assert!(err.to_string().contains("rules_file"), "{err}");
    }
}
