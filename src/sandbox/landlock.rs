//! Minimal Landlock ABI 1+ filesystem ruleset support.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use super::policy::SandboxPolicy;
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

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: i32 = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

pub(crate) struct PathRule {
    pub path: PathBuf,
    pub access: u64,
}

/// Query the running kernel's Landlock ABI. A positive value is required.
pub(crate) fn abi() -> Result<u32, SandboxError> {
    // SAFETY: the null pointer is the documented version query; no memory is
    // read or written by this call.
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
    let error = std::io::Error::last_os_error();
    if is_unavailable(&error) {
        Err(SandboxError::Unsupported(format!(
            "landlock_create_ruleset: {error}"
        )))
    } else {
        Err(SandboxError::Setup(format!(
            "landlock_create_ruleset: {error}"
        )))
    }
}

pub(crate) fn apply(policy: &SandboxPolicy, abi: u32) -> Result<(), SandboxError> {
    let handled = handled_rights(abi);
    let rules = policy.rules(handled)?;
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    // SAFETY: the attribute is a valid, initialized ruleset descriptor of the
    // size the kernel expects for the filesystem-only ABI 1 structure.
    let ruleset = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if ruleset < 0 {
        let error = std::io::Error::last_os_error();
        return Err(if is_unavailable(&error) {
            SandboxError::Unsupported(format!("landlock_create_ruleset: {error}"))
        } else {
            SandboxError::Setup(format!("landlock_create_ruleset: {error}"))
        });
    }
    let ruleset = i32::try_from(ruleset).map_err(|_| {
        SandboxError::Setup("landlock_create_ruleset returned an invalid descriptor".to_owned())
    })?;

    let result = (|| {
        for rule in rules {
            let path = CString::new(rule.path.as_os_str().as_bytes()).map_err(|_| {
                SandboxError::Policy(format!(
                    "sandbox path contains a NUL byte: {}",
                    rule.path.display()
                ))
            })?;
            // SAFETY: path is a valid NUL-terminated string and the flags only
            // request a path descriptor.
            let parent = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if parent < 0 {
                let error = std::io::Error::last_os_error();
                return Err(if error.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::Policy(format!(
                        "sandbox path is missing: {}",
                        rule.path.display()
                    ))
                } else {
                    SandboxError::Setup(format!(
                        "failed to open sandbox path {}: {error}",
                        rule.path.display()
                    ))
                });
            }
            let path_rule = PathBeneath {
                allowed_access: rule.access & handled,
                parent_fd: parent,
            };
            // SAFETY: the rule is a valid packed path-beneath attribute and the
            // parent descriptor stays open for the call.
            let added = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &path_rule as *const PathBeneath,
                    0u32,
                )
            };
            // SAFETY: the descriptor is owned by this function.
            unsafe {
                libc::close(parent);
            }
            if added < 0 {
                let error = std::io::Error::last_os_error();
                return Err(if error.kind() == std::io::ErrorKind::NotFound {
                    SandboxError::Policy(format!(
                        "sandbox path is missing: {}",
                        rule.path.display()
                    ))
                } else {
                    SandboxError::Setup(format!(
                        "landlock_add_rule({}): {error}",
                        rule.path.display()
                    ))
                });
            }
        }
        // SAFETY: no_new_privs was set before this call and the descriptor is
        // a ruleset created above.
        let restricted = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) };
        if restricted < 0 {
            let error = std::io::Error::last_os_error();
            return Err(if is_unavailable(&error) {
                SandboxError::Unsupported(format!("landlock_restrict_self: {error}"))
            } else {
                SandboxError::Setup(format!("landlock_restrict_self: {error}"))
            });
        }
        Ok(())
    })();

    // SAFETY: the descriptor is owned by this function.
    unsafe {
        libc::close(ruleset);
    }
    result
}

fn handled_rights(abi: u32) -> u64 {
    // ABI 1 supports the original filesystem rights, including EXECUTE. The
    // proxy deliberately handles EXECUTE but never grants it to a path.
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
    fn rights_are_masked_by_abi() {
        let abi1 = handled_rights(1);
        assert_eq!(abi1 & REFER, 0);
        assert_eq!(abi1 & TRUNCATE, 0);
        assert_ne!(abi1 & EXECUTE, 0);

        let abi2 = handled_rights(2);
        assert_ne!(abi2 & REFER, 0);
        assert_eq!(abi2 & TRUNCATE, 0);

        let abi3 = handled_rights(3);
        assert_ne!(abi3 & TRUNCATE, 0);
        assert_eq!(abi3 & IOCTL_DEV, 0);

        assert_ne!(handled_rights(5) & IOCTL_DEV, 0);
    }
}
