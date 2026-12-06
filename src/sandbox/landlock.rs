//! Landlock ABI 1–6 filesystem, TCP network port, and IPC scope confinement.
//!
//! - ABI 1 (Linux 5.13): core filesystem rights (`EXECUTE` handled, never granted)
//! - ABI 2 (Linux 5.19): `REFER` (handled, never granted)
//! - ABI 3 (Linux 6.2):  `TRUNCATE`
//! - ABI 4 (Linux 6.7):  `BIND_TCP` and `CONNECT_TCP` port rules
//! - ABI 5 (Linux 6.10): `IOCTL_DEV` (handled, never granted)
//! - ABI 6 (Linux 6.12): `ABSTRACT_UNIX_SOCKET` and `SIGNAL` IPC scoping

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use super::{SandboxError, is_unavailable};

pub(crate) const EXECUTE: u64 = 1 << 0;
pub(crate) const WRITE_FILE: u64 = 1 << 1;
pub(crate) const READ_FILE: u64 = 1 << 2;
pub(crate) const READ_DIR: u64 = 1 << 3;
pub(crate) const REMOVE_DIR: u64 = 1 << 4;
pub(crate) const REMOVE_FILE: u64 = 1 << 5;
pub(crate) const MAKE_CHAR: u64 = 1 << 6;
pub(crate) const MAKE_DIR: u64 = 1 << 7;
pub(crate) const MAKE_REG: u64 = 1 << 8;
pub(crate) const MAKE_SOCK: u64 = 1 << 9;
pub(crate) const MAKE_FIFO: u64 = 1 << 10;
pub(crate) const MAKE_BLOCK: u64 = 1 << 11;
pub(crate) const MAKE_SYM: u64 = 1 << 12;
pub(crate) const REFER: u64 = 1 << 13;
pub(crate) const TRUNCATE: u64 = 1 << 14;
pub(crate) const IOCTL_DEV: u64 = 1 << 15;

/// Filesystem access rights that Linux permits only on directory descriptors.
const DIRECTORY_ONLY_RIGHTS: u64 = READ_DIR
    | REMOVE_DIR
    | REMOVE_FILE
    | MAKE_CHAR
    | MAKE_DIR
    | MAKE_REG
    | MAKE_SOCK
    | MAKE_FIFO
    | MAKE_BLOCK
    | MAKE_SYM
    | REFER;

pub(crate) const BIND_TCP: u64 = 1 << 0;
pub(crate) const CONNECT_TCP: u64 = 1 << 1;

pub(crate) const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
pub(crate) const SCOPE_SIGNAL: u64 = 1 << 1;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: i32 = 1;
const LANDLOCK_RULE_NET_PORT: i32 = 2;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    /// TCP port in **host byte order** (`0..=65535`). Port `0` grants ephemeral
    /// port assignment for `bind(..., port 0)`.
    port: u64,
}

pub(crate) struct PathRule {
    pub path: PathBuf,
    pub access: u64,
    pub expect_dir: bool,
}

pub(crate) struct RulesetSpec {
    pub paths: Vec<PathRule>,
    pub enforce_net: bool,
    pub bind_tcp_ports: Vec<u16>,
    pub connect_tcp_ports: Vec<u16>,
    pub enforce_scope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LandlockApplied {
    pub abi: u32,
    pub net_active: bool,
    pub scope_active: bool,
}

/// Query the running kernel's Landlock ABI. A positive value is required.
pub(crate) fn abi() -> Result<u32, SandboxError> {
    // SAFETY: a null attribute pointer with size 0 and the VERSION flag is the
    // documented read-only ABI query; no memory is read or written.
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if result > 0 {
        return u32::try_from(result)
            .map_err(|_| SandboxError::Setup(format!("unexpected Landlock ABI value: {result}")));
    }
    if result == 0 {
        return Err(SandboxError::Setup(
            "landlock_create_ruleset returned unexpected ABI 0".to_owned(),
        ));
    }
    let error = std::io::Error::last_os_error();
    Err(classify_syscall_error("landlock_create_ruleset", &error))
}

pub(crate) fn apply(spec: &RulesetSpec, abi: u32) -> Result<LandlockApplied, SandboxError> {
    let handled_fs = handled_fs_rights(abi);
    let net_active = spec.enforce_net && abi >= 4;
    let scope_active = spec.enforce_scope && abi >= 6;
    let handled_net = if net_active {
        BIND_TCP | CONNECT_TCP
    } else {
        0
    };
    let scoped = if scope_active {
        SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
    } else {
        0
    };
    let attr = RulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };
    let attr_size = ruleset_attr_size(abi);

    // SAFETY: `attr` is initialized and `attr_size` matches the exact prefix
    // size defined for `abi` (8, 16, or 24 bytes).
    let ruleset = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset < 0 {
        let error = std::io::Error::last_os_error();
        return Err(classify_syscall_error("landlock_create_ruleset", &error));
    }
    let ruleset = i32::try_from(ruleset).map_err(|_| {
        SandboxError::Setup("landlock_create_ruleset returned an invalid descriptor".to_owned())
    })?;

    let result = (|| {
        for rule in &spec.paths {
            add_path_rule(ruleset, rule, handled_fs)?;
        }
        if net_active {
            for &port in &spec.bind_tcp_ports {
                add_net_rule(ruleset, port, BIND_TCP)?;
            }
            for &port in &spec.connect_tcp_ports {
                add_net_rule(ruleset, port, CONNECT_TCP)?;
            }
        }
        // SAFETY: `PR_SET_NO_NEW_PRIVS` was set before this call and `ruleset`
        // is a valid Landlock ruleset descriptor owned by this function.
        let restricted = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) };
        if restricted < 0 {
            let error = std::io::Error::last_os_error();
            return Err(classify_syscall_error("landlock_restrict_self", &error));
        }
        Ok(LandlockApplied {
            abi,
            net_active,
            scope_active,
        })
    })();

    // SAFETY: `ruleset` is owned by this function and closed exactly once.
    unsafe {
        libc::close(ruleset);
    }
    result
}

fn add_path_rule(ruleset: i32, rule: &PathRule, handled_fs: u64) -> Result<(), SandboxError> {
    let path = CString::new(rule.path.as_os_str().as_bytes()).map_err(|_| {
        SandboxError::Policy(format!(
            "sandbox path contains a NUL byte: {}",
            rule.path.display()
        ))
    })?;
    // SAFETY: `path` is a valid NUL-terminated string and `O_PATH` only opens a path handle.
    let parent = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if parent < 0 {
        let error = std::io::Error::last_os_error();
        return Err(if error.kind() == std::io::ErrorKind::NotFound {
            SandboxError::Policy(format!("sandbox path is missing: {}", rule.path.display()))
        } else {
            SandboxError::Setup(format!(
                "failed to open sandbox path {}: {error}",
                rule.path.display()
            ))
        });
    }

    let step = (|| {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent` is a valid open descriptor and `stat` is writable.
        if unsafe { libc::fstat(parent, &mut stat) } != 0 {
            return Err(SandboxError::Setup(format!(
                "fstat failed on sandbox path {}: {}",
                rule.path.display(),
                std::io::Error::last_os_error()
            )));
        }
        let is_dir = (stat.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let access = rule.access & handled_fs;
        if rule.expect_dir && !is_dir {
            return Err(SandboxError::Policy(format!(
                "sandbox directory path changed to non-directory: {}",
                rule.path.display()
            )));
        }
        if !is_dir && (access & DIRECTORY_ONLY_RIGHTS) != 0 {
            return Err(SandboxError::Policy(format!(
                "refusing directory-only Landlock rights on non-directory: {}",
                rule.path.display()
            )));
        }
        let path_rule = PathBeneath {
            allowed_access: access,
            parent_fd: parent,
        };
        // SAFETY: `path_rule` is a valid packed attribute and `parent` stays open for the call.
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset,
                LANDLOCK_RULE_PATH_BENEATH,
                &path_rule as *const PathBeneath,
                0u32,
            )
        };
        if added < 0 {
            let error = std::io::Error::last_os_error();
            return Err(if error.kind() == std::io::ErrorKind::NotFound {
                SandboxError::Policy(format!("sandbox path is missing: {}", rule.path.display()))
            } else if is_unavailable(&error) {
                SandboxError::Unsupported(format!(
                    "landlock_add_rule({}): {error}{}",
                    rule.path.display(),
                    systemd_hint(&error)
                ))
            } else {
                SandboxError::Setup(format!(
                    "landlock_add_rule({}): {error}",
                    rule.path.display()
                ))
            });
        }
        Ok(())
    })();

    // SAFETY: `parent` is owned by this function.
    unsafe {
        libc::close(parent);
    }
    step
}

fn add_net_rule(ruleset: i32, port: u16, access: u64) -> Result<(), SandboxError> {
    let net_rule = NetPortAttr {
        allowed_access: access,
        port: u64::from(port),
    };
    // SAFETY: `net_rule` is a valid initialized `landlock_net_port_attr`.
    let added = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset,
            LANDLOCK_RULE_NET_PORT,
            &net_rule as *const NetPortAttr,
            0u32,
        )
    };
    if added < 0 {
        let error = std::io::Error::last_os_error();
        return Err(if is_unavailable(&error) {
            SandboxError::Unsupported(format!(
                "landlock_add_rule(port {port}): {error}{}",
                systemd_hint(&error)
            ))
        } else {
            SandboxError::Setup(format!("landlock_add_rule(port {port}): {error}"))
        });
    }
    Ok(())
}

fn classify_syscall_error(call: &str, error: &std::io::Error) -> SandboxError {
    if is_unavailable(error) {
        SandboxError::Unsupported(format!("{call}: {error}{}", systemd_hint(error)))
    } else {
        SandboxError::Setup(format!("{call}: {error}"))
    }
}

fn systemd_hint(error: &std::io::Error) -> &'static str {
    if error.raw_os_error() == Some(libc::EPERM) {
        "; check that the systemd unit SystemCallFilter allows landlock_create_ruleset, landlock_add_rule, and landlock_restrict_self"
    } else {
        ""
    }
}

pub(crate) fn ruleset_attr_size(abi: u32) -> usize {
    if abi >= 6 {
        std::mem::size_of::<RulesetAttr>()
    } else if abi >= 4 {
        std::mem::offset_of!(RulesetAttr, scoped)
    } else {
        std::mem::offset_of!(RulesetAttr, handled_access_net)
    }
}

pub(crate) fn handled_fs_rights(abi: u32) -> u64 {
    // ABI 1 handles all original filesystem rights including EXECUTE, which is
    // never granted to any path.
    let mut rights = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    if abi >= 2 {
        rights |= REFER;
    }
    if abi >= 3 {
        rights |= TRUNCATE;
    }
    if abi >= 5 {
        rights |= IOCTL_DEV;
    }
    rights
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rights_and_attr_sizes_follow_abi_versions() {
        assert_eq!(std::mem::size_of::<PathBeneath>(), 12);
        assert_eq!(std::mem::size_of::<NetPortAttr>(), 16);
        assert_eq!(ruleset_attr_size(1), 8);
        assert_eq!(ruleset_attr_size(3), 8);
        assert_eq!(ruleset_attr_size(4), 16);
        assert_eq!(ruleset_attr_size(5), 16);
        assert_eq!(ruleset_attr_size(6), 24);
        assert_eq!(ruleset_attr_size(8), 24);

        let abi1 = handled_fs_rights(1);
        assert_eq!(abi1 & REFER, 0);
        assert_eq!(abi1 & TRUNCATE, 0);
        assert_ne!(abi1 & EXECUTE, 0);

        let abi2 = handled_fs_rights(2);
        assert_ne!(abi2 & REFER, 0);
        assert_eq!(abi2 & TRUNCATE, 0);

        let abi3 = handled_fs_rights(3);
        assert_ne!(abi3 & TRUNCATE, 0);
        assert_eq!(abi3 & IOCTL_DEV, 0);

        assert_ne!(handled_fs_rights(5) & IOCTL_DEV, 0);
    }
}
