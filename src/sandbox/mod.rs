//! In-process Landlock and seccomp confinement for long-running processes.
//!
//! The ruleset and filter are installed before the Tokio runtime is built.
//! Landlock restricts the filesystem to the paths a process needs, and seccomp
//! removes syscalls that the proxy and console do not use. Both mechanisms are
//! unprivileged and require `PR_SET_NO_NEW_PRIVS`.

pub(crate) mod landlock;
pub mod policy;
mod seccomp;

use std::fmt;

use crate::config::SandboxMode;

pub use policy::SandboxPolicy;

/// Why a sandbox could not be installed or a policy was rejected.
#[derive(Debug)]
pub enum SandboxError {
    /// The kernel, LSM, or service manager does not support the mechanism.
    Unsupported(String),
    /// The mechanism is supported but setup failed (or a path is invalid).
    Setup(String),
    /// A reload would widen the ruleset that is already active.
    Policy(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(message) => write!(formatter, "{message}"),
            Self::Setup(message) => write!(formatter, "{message}"),
            Self::Policy(message) => write!(formatter, "{message}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Outcome of applying a policy. `auto` returns warnings for unavailable
/// mechanisms; `require` turns any warning into an error.
#[derive(Debug, Default)]
pub struct SandboxReport {
    pub landlock_abi: Option<u32>,
    pub seccomp_active: bool,
    pub warnings: Vec<String>,
}

impl SandboxReport {
    pub fn active_mechanisms(&self) -> usize {
        usize::from(self.landlock_abi.is_some()) + usize::from(self.seccomp_active)
    }
}

impl SandboxPolicy {
    /// Apply seccomp first, then Landlock, on the calling thread.
    ///
    /// The caller must invoke this before creating any runtime thread. A
    /// pre-existing thread would not receive the Landlock domain.
    pub fn apply(&self) -> Result<SandboxReport, SandboxError> {
        let mode = self.mode();
        if mode == SandboxMode::Off {
            return Ok(SandboxReport {
                warnings: vec!["in-process sandbox disabled by configuration".to_owned()],
                ..SandboxReport::default()
            });
        }

        set_no_new_privs()?;

        let mut report = SandboxReport::default();
        match seccomp::apply() {
            Ok(()) => report.seccomp_active = true,
            Err(SandboxError::Unsupported(message)) => {
                report
                    .warnings
                    .push(format!("seccomp unavailable: {message}"));
            }
            Err(error) => return Err(error),
        }

        match landlock::abi() {
            Ok(abi) => {
                self.prepare_write_dirs()?;
                self.assert_single_thread()?;
                landlock::apply(self, abi)?;
                report.landlock_abi = Some(abi);
            }
            Err(SandboxError::Unsupported(message)) => {
                report
                    .warnings
                    .push(format!("landlock unavailable: {message}"));
            }
            Err(error) => return Err(error),
        }

        if mode == SandboxMode::Require {
            if report.landlock_abi.is_none() || !report.seccomp_active {
                return Err(SandboxError::Unsupported(format!(
                    "sandbox mode `require` needs both Landlock and seccomp: {}",
                    report.warnings.join("; ")
                )));
            }
            if let Some(warning) = report.warnings.first() {
                return Err(SandboxError::Unsupported(format!(
                    "sandbox mode `require` failed: {warning}"
                )));
            }
        }

        if report.active_mechanisms() > 0 {
            set_not_dumpable();
        }
        Ok(report)
    }
}

fn set_no_new_privs() -> Result<(), SandboxError> {
    // SAFETY: prctl is variadic in C but libc models it with fixed arguments;
    // PR_SET_NO_NEW_PRIVS ignores the remaining arguments.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if result == 0 {
        Ok(())
    } else {
        Err(SandboxError::Setup(format!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        )))
    }
}

fn set_not_dumpable() {
    // SAFETY: PR_SET_DUMPABLE ignores the remaining arguments.
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if result != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "PR_SET_DUMPABLE(0) failed; the process may remain inspectable through /proc"
        );
    }
}

/// True when an error means the mechanism is not available rather than the
/// policy or the program being wrong.
pub(crate) fn is_unavailable(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
    )
}
