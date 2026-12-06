//! Post-bind Linux capability dropping.
//!
//! After listening sockets are bound during Stage 1, unprivileged service
//! processes no longer need `CAP_NET_BIND_SERVICE` (or any other capability).
//! Clearing ambient, effective, permitted, and inheritable sets before Stage 2
//! ensures that even a compromised worker cannot bind another privileged port.

use std::io;

use tracing::warn;

use super::SandboxError;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
const CAP_NET_BIND_SERVICE_MASK: u32 = 1 << 10;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Drop capabilities after Stage 1 socket binding.
///
/// For non-root runs (`geteuid() != 0`), clears every ambient, effective,
/// permitted, and inheritable capability and verifies with `capget` that all
/// sets are zero, returning `Ok(true)`.
///
/// For ad-hoc root runs (`geteuid() == 0`), clears only `CAP_NET_BIND_SERVICE`
/// so root's ownership/access semantics on state directories stay intact, logs
/// a warning, and returns `Ok(false)`.
pub(crate) fn drop_after_bind() -> Result<bool, SandboxError> {
    // SAFETY: PR_CAP_AMBIENT with PR_CAP_AMBIENT_CLEAR_ALL takes zeroed trailing args.
    let ambient = unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    if ambient != 0 {
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
            return Err(SandboxError::Setup(format!(
                "PR_CAP_AMBIENT_CLEAR_ALL failed: {error}"
            )));
        }
    }

    // SAFETY: geteuid takes no arguments and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    if is_root {
        let mut data = capget()?;
        data[0].effective &= !CAP_NET_BIND_SERVICE_MASK;
        data[0].permitted &= !CAP_NET_BIND_SERVICE_MASK;
        data[0].inheritable &= !CAP_NET_BIND_SERVICE_MASK;
        capset(&data)?;
        warn!(
            "running as root; dropped CAP_NET_BIND_SERVICE only (run as an unprivileged service user to clear all capabilities)"
        );
        return Ok(false);
    }

    let zero = [CapUserData::default(); 2];
    capset(&zero)?;
    let observed = capget()?;
    if observed != zero {
        return Err(SandboxError::Setup(
            "capabilities remained non-zero after capset".to_owned(),
        ));
    }
    Ok(true)
}

fn capget() -> Result<[CapUserData; 2], SandboxError> {
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    // SAFETY: header uses LINUX_CAPABILITY_VERSION_3, which pairs with two CapUserData words.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapUserHeader,
            data.as_mut_ptr(),
        )
    };
    if result == 0 {
        Ok(data)
    } else {
        Err(SandboxError::Setup(format!(
            "capget failed: {}",
            io::Error::last_os_error()
        )))
    }
}

fn capset(data: &[CapUserData; 2]) -> Result<(), SandboxError> {
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    // SAFETY: header uses LINUX_CAPABILITY_VERSION_3, which reads two CapUserData words.
    let result = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &mut header as *mut CapUserHeader,
            data.as_ptr(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(SandboxError::Setup(format!(
            "capset failed: {}",
            io::Error::last_os_error()
        )))
    }
}
