//! Two-stage in-process Landlock and seccomp confinement for Kunato commands.
//!
//! 1. **Stage 1** runs single-threaded right after reading the main YAML file.
//!    It sets `PR_SET_NO_NEW_PRIVS`, prepares exact writable directories,
//!    verifies the single-thread invariant, and installs Landlock Layer 1
//!    covering startup paths (`EXECUTE` is handled and never granted).
//! 2. The caller synchronously compiles external rules/GeoIP, loads one-shot
//!    secrets/roots (manual TLS keys, native root CAs, `console-token`), and
//!    binds every listening TCP/UDP socket.
//! 3. **Stage 2** drops capabilities (`CAP_NET_BIND_SERVICE` and all other
//!    sets for non-root users), re-verifies the single-thread invariant,
//!    stacks Landlock Layer 2 (strictly narrower runtime paths + ABI 4 TCP
//!    port rules + ABI 6 IPC scoping), sets `PR_SET_DUMPABLE(0)`, and finally
//!    installs a single seccomp BPF filter that locks out `landlock_*`,
//!    `seccomp`, `capset`, `listen`, and `prctl(PR_SET_DUMPABLE, ...)`.

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod bpf;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod caps;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) mod landlock;
pub mod policy;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod seccomp;

use std::fmt;

use crate::config::{SandboxMode, SandboxNetworkMode, SandboxSeccompMode, SandboxSpec};

pub use policy::{ActiveSandbox, PolicySummary, Profile, SandboxPlan};

/// Why a sandbox could not be installed or a policy was rejected.
#[derive(Debug)]
pub enum SandboxError {
    /// The kernel, LSM, architecture, or service manager lacks support.
    Unsupported(String),
    /// The mechanism is supported but setup failed (or an invariant broke).
    Setup(String),
    /// A policy entry is invalid or a reload would widen the active ruleset.
    Policy(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(message) | Self::Setup(message) | Self::Policy(message) => {
                write!(formatter, "{message}")
            }
        }
    }
}

impl std::error::Error for SandboxError {}

/// Non-destructive probe result used by `kunato --validate`.
#[derive(Debug, Clone)]
pub struct SandboxProbe {
    pub landlock_abi: Option<u32>,
    pub landlock_error: Option<String>,
    pub seccomp_available: bool,
}

impl SandboxProbe {
    pub fn detect() -> Self {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let (landlock_abi, landlock_error) = match landlock::abi() {
                Ok(abi) => (Some(abi), None),
                Err(error) => (None, Some(error.to_string())),
            };
            Self {
                landlock_abi,
                landlock_error,
                seccomp_available: seccomp::probe(),
            }
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            Self {
                landlock_abi: None,
                landlock_error: Some(
                    "in-process sandbox is only supported on Linux x86_64/aarch64".to_owned(),
                ),
                seccomp_available: false,
            }
        }
    }

    pub fn supports_net(&self) -> bool {
        self.landlock_abi.is_some_and(|abi| abi >= 4)
    }

    pub fn supports_scope(&self) -> bool {
        self.landlock_abi.is_some_and(|abi| abi >= 6)
    }

    /// Check whether this host satisfies `spec` without installing any filter.
    pub fn check_requirements(&self, spec: SandboxSpec) -> Result<(), SandboxError> {
        if spec.mode == SandboxMode::Off {
            return Ok(());
        }
        if spec.mode == SandboxMode::Require {
            let mut missing = Vec::new();
            if self.landlock_abi.is_none() {
                missing.push(
                    self.landlock_error
                        .clone()
                        .unwrap_or_else(|| "Landlock unavailable".to_owned()),
                );
            }
            if !self.seccomp_available {
                missing.push("seccomp unavailable".to_owned());
            }
            if !missing.is_empty() {
                return Err(SandboxError::Unsupported(format!(
                    "sandbox mode `require` needs both Landlock and seccomp: {}",
                    missing.join("; ")
                )));
            }
        }
        if spec.network == SandboxNetworkMode::Require && !self.supports_net() {
            return Err(SandboxError::Unsupported(format!(
                "sandbox.network `require` needs Landlock ABI 4+ (Linux 6.7+); detected ABI: {}",
                self.landlock_abi
                    .map_or_else(|| "none".to_owned(), |abi| abi.to_string())
            )));
        }
        Ok(())
    }
}

/// Outcome of applying Stage 1 and Stage 2.
#[derive(Debug, Clone)]
pub struct SandboxReport {
    pub profile: Profile,
    pub mode: SandboxMode,
    pub landlock_abi: Option<u32>,
    pub landlock_net: bool,
    pub landlock_scope: bool,
    pub seccomp_mode: Option<SandboxSeccompMode>,
    pub caps_dropped: bool,
    pub summary: PolicySummary,
    pub warnings: Vec<String>,
}

impl SandboxReport {
    pub fn active_mechanisms(&self) -> usize {
        usize::from(self.landlock_abi.is_some()) + usize::from(self.seccomp_mode.is_some())
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
struct Stage1Landlock {
    abi: u32,
    thread_probe: policy::ThreadCountProbe,
}

/// Token proving Stage 1 has completed. Consumed by [`Stage1Guard::lock_stage2`]
/// right before creating the Tokio runtime.
pub struct Stage1Guard {
    plan: SandboxPlan,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    stage1_landlock: Option<Stage1Landlock>,
    warnings: Vec<String>,
}

impl SandboxPlan {
    /// Apply Stage 1 (filesystem-only Landlock over initialization paths).
    pub fn enter_stage1(mut self) -> Result<Stage1Guard, SandboxError> {
        let mode = self.spec.mode;
        if mode == SandboxMode::Off {
            return Ok(Stage1Guard {
                plan: self,
                #[cfg(all(
                    target_os = "linux",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                ))]
                stage1_landlock: None,
                warnings: vec!["in-process sandbox disabled by configuration".to_owned()],
            });
        }

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            set_no_new_privs()?;
            let mut warnings = Vec::new();
            let stage1_landlock = match landlock::abi() {
                Ok(abi) => {
                    self.stage1.prepare_write_dirs()?;
                    self.stage2.refresh_canonical_existing()?;
                    let mut thread_probe = policy::ThreadCountProbe::open();
                    thread_probe.assert_single_thread_before_landlock(mode)?;
                    let handled = landlock::handled_fs_rights(abi);
                    let spec = landlock::RulesetSpec {
                        paths: self.stage1.to_landlock_rules(handled)?,
                        enforce_net: false,
                        bind_tcp_ports: Vec::new(),
                        connect_tcp_ports: Vec::new(),
                        enforce_scope: false,
                    };
                    match landlock::apply(&spec, abi) {
                        Ok(applied) => Some(Stage1Landlock {
                            abi: applied.abi,
                            thread_probe,
                        }),
                        Err(SandboxError::Unsupported(message)) => {
                            warnings.push(format!("landlock stage1 unavailable: {message}"));
                            None
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(SandboxError::Unsupported(message)) => {
                    warnings.push(format!("landlock unavailable: {message}"));
                    None
                }
                Err(error) => return Err(error),
            };
            Ok(Stage1Guard {
                plan: self,
                stage1_landlock,
                warnings,
            })
        }

        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let message = "in-process sandbox is only supported on Linux x86_64/aarch64".to_owned();
            if mode == SandboxMode::Require || self.spec.network == SandboxNetworkMode::Require {
                return Err(SandboxError::Unsupported(message));
            }
            Ok(Stage1Guard {
                plan: self,
                warnings: vec![message],
            })
        }
    }
}

impl Stage1Guard {
    /// Drop post-bind capabilities, stack Landlock Stage 2 (runtime FS + ABI 4
    /// TCP ports + ABI 6 IPC scope), set `PR_SET_DUMPABLE(0)`, and install the
    /// single seccomp BPF filter.
    pub fn lock_stage2(self) -> Result<(SandboxReport, ActiveSandbox), SandboxError> {
        let Self {
            plan,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            stage1_landlock,
            mut warnings,
        } = self;
        let mode = plan.spec.mode;
        if mode == SandboxMode::Off {
            let report = SandboxReport {
                profile: plan.profile,
                mode,
                landlock_abi: None,
                landlock_net: false,
                landlock_scope: false,
                seccomp_mode: None,
                caps_dropped: false,
                summary: PolicySummary::default(),
                warnings,
            };
            let active = ActiveSandbox::inactive(plan.spec);
            return Ok((report, active));
        }

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            let caps_dropped = match caps::drop_after_bind() {
                Ok(all_cleared) => all_cleared,
                Err(error) if mode == SandboxMode::Require => return Err(error),
                Err(error) => {
                    warnings.push(format!("capability drop failed: {error}"));
                    false
                }
            };

            let mut final_abi = None;
            let mut landlock_net = false;
            let mut landlock_scope = false;
            if let Some(Stage1Landlock {
                abi,
                mut thread_probe,
            }) = stage1_landlock
            {
                thread_probe.assert_single_thread_locked(mode)?;
                // Close `/proc/self/status` before Stage 2 Landlock and seccomp
                // so no `/proc` descriptor survives into the runtime.
                drop(thread_probe);
                let handled = landlock::handled_fs_rights(abi);
                let spec = landlock::RulesetSpec {
                    paths: plan.stage2.to_landlock_rules(handled)?,
                    enforce_net: plan.enforce_net(),
                    bind_tcp_ports: plan.bind_tcp_ports.iter().copied().collect(),
                    connect_tcp_ports: plan.connect_tcp_ports.iter().copied().collect(),
                    enforce_scope: true,
                };
                match landlock::apply(&spec, abi) {
                    Ok(applied) => {
                        final_abi = Some(applied.abi);
                        landlock_net = applied.net_active;
                        landlock_scope = applied.scope_active;
                        if plan.enforce_net() && !applied.net_active {
                            warnings.push(format!(
                                "landlock TCP port rules unavailable (kernel ABI {abi} < 4)"
                            ));
                        }
                    }
                    Err(SandboxError::Unsupported(message)) => {
                        warnings.push(format!("landlock stage2 unavailable: {message}"));
                    }
                    Err(error) => return Err(error),
                }
            }

            if plan.spec.network == SandboxNetworkMode::Require && !landlock_net {
                return Err(SandboxError::Unsupported(format!(
                    "sandbox.network `require` needs Landlock ABI 4+ (Linux 6.7+); {}",
                    warnings.join("; ")
                )));
            }

            // Set `PR_SET_DUMPABLE(0)` BEFORE installing seccomp so the
            // process can never flip dumpability back to 1.
            set_not_dumpable();

            let seccomp_mode = match seccomp::apply(plan.spec.seccomp, plan.syscall_profile()) {
                Ok(resolved) => Some(resolved),
                Err(SandboxError::Unsupported(message)) => {
                    warnings.push(format!("seccomp unavailable: {message}"));
                    None
                }
                Err(error) => return Err(error),
            };

            if mode == SandboxMode::Require && (final_abi.is_none() || seccomp_mode.is_none()) {
                return Err(SandboxError::Unsupported(format!(
                    "sandbox mode `require` needs both Landlock and seccomp: {}",
                    warnings.join("; ")
                )));
            }

            let active = ActiveSandbox::from_stage2(&plan, final_abi.is_some(), landlock_net);
            let report = SandboxReport {
                profile: plan.profile,
                mode,
                landlock_abi: final_abi,
                landlock_net,
                landlock_scope,
                seccomp_mode,
                caps_dropped,
                summary: plan.stage2_summary(),
                warnings,
            };
            Ok((report, active))
        }

        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let active = ActiveSandbox::inactive(plan.spec);
            let report = SandboxReport {
                profile: plan.profile,
                mode,
                landlock_abi: None,
                landlock_net: false,
                landlock_scope: false,
                seccomp_mode: None,
                caps_dropped: false,
                summary: PolicySummary::default(),
                warnings,
            };
            Ok((report, active))
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn set_no_new_privs() -> Result<(), SandboxError> {
    // SAFETY: PR_SET_NO_NEW_PRIVS ignores trailing arguments.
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

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn set_not_dumpable() {
    // SAFETY: PR_SET_DUMPABLE ignores trailing arguments.
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if result != 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "PR_SET_DUMPABLE(0) failed; the process may remain inspectable through /proc"
        );
    }
}

/// True when an errno means the kernel, LSM, or outer seccomp filter does not
/// make the mechanism available (as opposed to an invalid policy or bug).
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) fn is_unavailable(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
    )
}
