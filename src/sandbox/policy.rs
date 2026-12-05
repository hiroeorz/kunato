//! Path allowlist derivation for the proxy and console.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use tracing::warn;

use crate::config::{ConfigPaths, SandboxMode};

use super::SandboxError;
use super::landlock::{
    self, MAKE_DIR, MAKE_REG, READ_DIR, READ_FILE, REFER, REMOVE_DIR, REMOVE_FILE, TRUNCATE,
    WRITE_FILE,
};

/// Filesystem paths for one process. `write_dirs` always include read rights.
#[derive(Debug)]
pub struct SandboxPolicy {
    mode: SandboxMode,
    read_dirs: BTreeSet<PathBuf>,
    read_files: BTreeSet<PathBuf>,
    write_dirs: BTreeSet<PathBuf>,
    create_write_dirs: BTreeSet<PathBuf>,
}

impl SandboxPolicy {
    /// Proxy profile: configuration, rules, certificates, GeoIP, CA, resolver.
    pub fn for_proxy(paths: &ConfigPaths) -> Result<Self, SandboxError> {
        let mut policy = Self::new(paths.sandbox.mode);
        let config_dir = parent_dir(&paths.config_file)?;
        policy.add_read_dir(&config_dir, true)?;
        policy.add_common()?;

        if let Some(rules) = &paths.rules_file {
            let parent = parent_dir(rules)?;
            if paths.rules_update_enabled {
                policy.add_write_dir(&parent, true)?;
            } else {
                policy.add_read_dir(&parent, false)?;
            }
        }
        if let Some(overrides) = &paths.overrides_file {
            policy.add_read_dir(&parent_dir(overrides)?, false)?;
        }
        if let Some(tls) = &paths.tls {
            for path in [tls.cert_file.as_ref(), tls.key_file.as_ref()]
                .into_iter()
                .flatten()
            {
                policy.add_read_dir(&parent_dir(path)?, true)?;
            }
        }
        if let Some(acme) = &paths.acme
            && acme.enabled
        {
            policy.add_write_dir(&acme.cache_dir, true)?;
        }
        if let Some(database) = &paths.geoip_database {
            policy.add_read_dir(&parent_dir(database)?, false)?;
        }
        policy.ensure_bounded()?;
        Ok(policy)
    }

    /// Console profile: settings, console state, console TLS, GeoIP/ASN, CA,
    /// resolver. The console never reads the proxy's rules or TLS key. The
    /// configuration file is read once, so it is granted as a file rather than
    /// exposing the whole configuration directory.
    pub fn for_console(paths: &ConfigPaths) -> Result<Self, SandboxError> {
        let mut policy = Self::new(paths.sandbox.mode);
        policy.add_read_file(&paths.config_file, true)?;
        policy.add_common()?;

        if paths.console.enabled {
            let storage = &paths.console.storage_dir;
            policy.add_write_dir(storage, true)?;
            if let Some(token) = &paths.console.auth_token_file {
                let parent = parent_dir(token)?;
                let under_storage = parent == *storage || parent.starts_with(storage);
                if under_storage {
                    policy.add_write_dir(&parent, true)?;
                } else {
                    policy.add_write_dir(&parent, false)?;
                }
            }
            if let Some(tls) = &paths.console.tls {
                for path in [tls.cert_file.as_ref(), tls.key_file.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    policy.add_read_dir(&parent_dir(path)?, true)?;
                }
            }
        }
        if let Some(database) = &paths.geoip_database {
            policy.add_read_dir(&parent_dir(database)?, false)?;
        }
        if let Some(database) = &paths.console.asn_database {
            policy.add_read_dir(&parent_dir(database)?, false)?;
        }
        policy.ensure_bounded()?;
        Ok(policy)
    }

    pub(crate) fn mode(&self) -> SandboxMode {
        self.mode
    }

    fn ensure_bounded(&self) -> Result<(), SandboxError> {
        let count = self.read_dirs.len() + self.read_files.len() + self.write_dirs.len();
        if count > 128 {
            return Err(SandboxError::Policy(format!(
                "sandbox policy has {count} paths; at most 128 are supported"
            )));
        }
        Ok(())
    }

    fn new(mode: SandboxMode) -> Self {
        Self {
            mode,
            read_dirs: BTreeSet::new(),
            read_files: BTreeSet::new(),
            write_dirs: BTreeSet::new(),
            create_write_dirs: BTreeSet::new(),
        }
    }

    fn add_common(&mut self) -> Result<(), SandboxError> {
        for path in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/etc/host.conf",
            "/etc/ssl/cert.pem",
            "/dev/urandom",
            "/dev/random",
        ] {
            self.add_read_file(Path::new(path), false)?;
        }
        for path in [
            "/etc/ssl/certs",
            "/etc/pki/tls/certs",
            "/etc/pki/ca-trust/extracted/pem",
            "/usr/share/ca-certificates",
            "/run/systemd/resolve",
        ] {
            self.add_read_dir(Path::new(path), false)?;
        }

        if cfg!(target_env = "gnu") {
            self.add_read_file(Path::new("/etc/ld.so.cache"), false)?;
            for path in ["/lib", "/lib64", "/usr/lib", "/usr/lib64"] {
                self.add_read_dir(Path::new(path), false)?;
            }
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

    fn add_read_dir(&mut self, path: &Path, required: bool) -> Result<(), SandboxError> {
        let path = normalize(path)?;
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(SandboxError::Policy(format!(
                    "sandbox read path is not a directory: {}",
                    path.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(SandboxError::Policy(format!(
                    "required sandbox directory is missing: {}",
                    path.display()
                )));
            }
            Err(error) => {
                return Err(SandboxError::Setup(format!(
                    "failed to inspect sandbox directory {}: {error}",
                    path.display()
                )));
            }
        }
        self.read_dirs.insert(path);
        Ok(())
    }

    fn add_read_file(&mut self, path: &Path, required: bool) -> Result<(), SandboxError> {
        let path = normalize(path)?;
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {
                return Err(SandboxError::Policy(format!(
                    "sandbox read file is a directory: {}",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !required => {
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(SandboxError::Policy(format!(
                    "required sandbox file is missing: {}",
                    path.display()
                )));
            }
            Err(error) => {
                return Err(SandboxError::Setup(format!(
                    "failed to inspect sandbox file {}: {error}",
                    path.display()
                )));
            }
        }
        self.read_files.insert(path);
        Ok(())
    }

    fn add_write_dir(&mut self, path: &Path, create: bool) -> Result<(), SandboxError> {
        let path = normalize(path)?;
        if path == Path::new("/") {
            return Err(SandboxError::Policy(
                "the filesystem root cannot be a sandbox write directory".to_owned(),
            ));
        }
        self.write_dirs.insert(path.clone());
        if create {
            self.create_write_dirs.insert(path);
        }
        Ok(())
    }

    /// Create the exact writable directories before `landlock_add_rule`.
    /// Falling back to a parent would silently widen the ruleset.
    pub(crate) fn prepare_write_dirs(&self) -> Result<(), SandboxError> {
        for path in &self.write_dirs {
            if path.exists() {
                if !path.is_dir() {
                    return Err(SandboxError::Policy(format!(
                        "sandbox write path is not a directory: {}",
                        path.display()
                    )));
                }
                continue;
            }
            if !self.create_write_dirs.contains(path) {
                return Err(SandboxError::Policy(format!(
                    "required sandbox write directory is missing: {}",
                    path.display()
                )));
            }
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path).map_err(|error| {
                SandboxError::Setup(format!(
                    "failed to create sandbox write directory {}: {error}",
                    path.display()
                ))
            })?;
        }
        Ok(())
    }

    /// A Landlock domain covers only the installing thread and later threads.
    /// A second task at this point would leave a worker unconfined.
    pub(crate) fn assert_single_thread(&self) -> Result<(), SandboxError> {
        match std::fs::read_dir("/proc/self/task") {
            Ok(entries) => {
                let count = entries.filter_map(Result::ok).count();
                if count != 1 {
                    return Err(SandboxError::Setup(format!(
                        "refusing to install Landlock with {count} existing threads; \
                         apply the sandbox before creating the runtime"
                    )));
                }
            }
            Err(error) => {
                warn!(
                    error = %error,
                    "cannot verify the thread count before Landlock; /proc is unavailable"
                );
            }
        }
        Ok(())
    }

    pub(crate) fn rules(&self, handled: u64) -> Result<Vec<landlock::PathRule>, SandboxError> {
        let read_directory = handled & (READ_FILE | READ_DIR);
        let read_file = handled & READ_FILE;
        let write_directory = handled
            & (READ_FILE
                | READ_DIR
                | WRITE_FILE
                | REMOVE_FILE
                | REMOVE_DIR
                | MAKE_REG
                | MAKE_DIR
                | TRUNCATE
                | REFER);

        let mut rules: BTreeMap<PathBuf, u64> = BTreeMap::new();
        for path in &self.read_dirs {
            let path = canonical_existing(path)?;
            *rules.entry(path).or_default() |= read_directory;
        }
        for path in &self.read_files {
            let path = canonical_existing(path)?;
            *rules.entry(path).or_default() |= read_file;
        }
        for path in &self.write_dirs {
            let path = canonical_existing(path)?;
            *rules.entry(path).or_default() |= write_directory;
        }
        Ok(rules
            .into_iter()
            .filter(|(_, access)| *access != 0)
            .map(|(path, access)| landlock::PathRule { path, access })
            .collect())
    }

    /// A reload must stay inside the startup ruleset. Adding a new rules file
    /// under an already-writable directory is accepted; changing the directory,
    /// a TLS path, or the mode requires a restart.
    pub fn check_reload(&self, candidate: &Self) -> Result<(), SandboxError> {
        if self.mode != candidate.mode {
            return Err(SandboxError::Policy(format!(
                "sandbox mode changed from `{}` to `{}`; restart required",
                self.mode.as_str(),
                candidate.mode.as_str()
            )));
        }
        for path in &candidate.read_dirs {
            if !self.covers_read(path) {
                return Err(SandboxError::Policy(format!(
                    "reload adds read directory outside the active sandbox: {}; restart required",
                    path.display()
                )));
            }
        }
        for path in &candidate.read_files {
            if !self.covers_read(path) {
                return Err(SandboxError::Policy(format!(
                    "reload adds read file outside the active sandbox: {}; restart required",
                    path.display()
                )));
            }
        }
        for path in &candidate.write_dirs {
            if !self.covers_write(path) {
                return Err(SandboxError::Policy(format!(
                    "reload adds write directory outside the active sandbox: {}; restart required",
                    path.display()
                )));
            }
        }
        Ok(())
    }

    fn covers_read(&self, path: &Path) -> bool {
        self.read_files.contains(path)
            || self
                .read_dirs
                .iter()
                .chain(self.write_dirs.iter())
                .any(|allowed| path == allowed || path.starts_with(allowed))
    }

    fn covers_write(&self, path: &Path) -> bool {
        self.write_dirs
            .iter()
            .any(|allowed| path == allowed || path.starts_with(allowed))
    }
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

fn normalize(path: &Path) -> Result<PathBuf, SandboxError> {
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
    if absolute
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(SandboxError::Policy(format!(
            "sandbox path contains `..`: {}",
            path.display()
        )));
    }
    if absolute == Path::new("/") {
        return Err(SandboxError::Policy(
            "the filesystem root cannot be granted".to_owned(),
        ));
    }
    if let Ok(canonical) = std::fs::canonicalize(&absolute) {
        if canonical == Path::new("/") {
            return Err(SandboxError::Policy(
                "the filesystem root cannot be granted".to_owned(),
            ));
        }
        return Ok(canonical);
    }
    if let Some(parent) = absolute.parent()
        && let Ok(canonical_parent) = std::fs::canonicalize(parent)
        && let Some(name) = absolute.file_name()
    {
        return Ok(canonical_parent.join(name));
    }
    Ok(absolute)
}

fn canonical_existing(path: &Path) -> Result<PathBuf, SandboxError> {
    std::fs::canonicalize(path).map_err(|error| {
        SandboxError::Setup(format!(
            "sandbox path disappeared after preparation ({}): {error}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigPaths, ConsolePaths, SandboxSpec};
    use std::os::unix::fs::PermissionsExt;

    fn paths(dir: &Path) -> ConfigPaths {
        let config_file = dir.join("kunato.yaml");
        std::fs::write(&config_file, "categories: []\n").expect("write config");
        ConfigPaths {
            config_file,
            rules_file: None,
            overrides_file: None,
            rules_update_enabled: false,
            tls: None,
            acme: None,
            geoip_database: None,
            console: ConsolePaths {
                enabled: false,
                storage_dir: dir.join("console"),
                auth_token_file: None,
                tls: None,
                asn_database: None,
            },
            sandbox: SandboxSpec {
                mode: SandboxMode::Auto,
            },
        }
    }

    #[test]
    fn rejects_a_reload_outside_the_active_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let initial = paths(dir.path());
        let policy = SandboxPolicy::for_proxy(&initial).expect("initial policy");

        let mut same = initial.clone();
        same.overrides_file = Some(dir.path().join("overrides.yaml"));
        let candidate = SandboxPolicy::for_proxy(&same).expect("candidate policy");
        policy.check_reload(&candidate).expect("same paths");

        let mut outside = initial;
        outside.overrides_file = Some(PathBuf::from("/tmp/outside-overrides.yaml"));
        let candidate = SandboxPolicy::for_proxy(&outside).expect("outside policy");
        let error = policy
            .check_reload(&candidate)
            .expect_err("outside path must be rejected");
        assert!(error.to_string().contains("restart required"), "{error}");
    }

    #[test]
    fn rejects_a_sandbox_mode_change_on_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let initial = paths(dir.path());
        let policy = SandboxPolicy::for_proxy(&initial).expect("initial policy");

        let mut candidate_paths = initial;
        candidate_paths.sandbox.mode = SandboxMode::Require;
        let candidate = SandboxPolicy::for_proxy(&candidate_paths).expect("candidate policy");
        let error = policy
            .check_reload(&candidate)
            .expect_err("mode change must be rejected");
        assert!(error.to_string().contains("restart required"), "{error}");
    }

    #[test]
    fn rejects_a_symlink_that_resolves_to_the_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("root-link");
        std::os::unix::fs::symlink("/", &link).expect("symlink");
        let error = normalize(&link).expect_err("root must be rejected");
        assert!(error.to_string().contains("root"), "{error}");
    }

    #[test]
    fn off_mode_does_not_install_mechanisms() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut initial = paths(dir.path());
        initial.sandbox.mode = SandboxMode::Off;
        let policy = SandboxPolicy::for_proxy(&initial).expect("policy");
        let report = policy.apply().expect("off mode");
        assert_eq!(report.active_mechanisms(), 0);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("disabled")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn prepares_exact_writable_directories() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut initial = paths(dir.path());
        initial.rules_file = Some(dir.path().join("state/rules.yaml"));
        initial.rules_update_enabled = true;
        let policy = SandboxPolicy::for_proxy(&initial).expect("policy");
        policy.prepare_write_dirs().expect("prepare");

        let state = dir.path().join("state");
        let metadata = std::fs::metadata(&state).expect("state");
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);

        let rules = policy.rules(0x7fff).expect("rules");
        let state_rule = rules
            .iter()
            .find(|rule| rule.path == std::fs::canonicalize(&state).expect("canonical"))
            .expect("state rule");
        assert_ne!(state_rule.access & WRITE_FILE, 0);
        assert_eq!(state_rule.access & landlock::EXECUTE, 0);
    }

    #[test]
    fn console_profile_does_not_grant_the_rules_or_proxy_tls_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let initial = paths(dir.path());
        let policy = SandboxPolicy::for_console(&initial).expect("console policy");
        policy.prepare_write_dirs().expect("prepare console state");
        let rules = policy.rules(0x7fff).expect("rules");
        assert!(
            rules
                .iter()
                .any(|rule| rule.path
                    == std::fs::canonicalize(&initial.config_file).expect("config")),
            "the config file itself is readable"
        );
        assert!(
            !rules
                .iter()
                .any(|rule| { rule.path == std::fs::canonicalize(dir.path()).expect("dir") }),
            "the proxy configuration directory is not granted as a directory"
        );
    }
}
