//! Minimal seccomp filters for the long-running processes.
//!
//! Two stacked filters are installed: a syscall deny-list and a socket-domain
//! filter. Both are built by hand with `libc::sock_filter`; no new dependency is
//! required.

use std::io;

use super::{SandboxError, is_unavailable};

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARGS0: u32 = 16;

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_KILL_PROCESS: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const SECCOMP_RET_ERRNO: u32 = libc::SECCOMP_RET_ERRNO;
const SECCOMP_RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: u32 = 0xc000_00b7;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

pub(crate) fn apply() -> Result<(), SandboxError> {
    install(&deny_filter())?;
    install(&socket_filter())?;
    Ok(())
}

fn deny_filter() -> Vec<libc::sock_filter> {
    let mut filter = arch_prelude();
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR));

    #[cfg(target_arch = "x86_64")]
    {
        // x32 syscalls share the x86_64 audit architecture but use a separate
        // syscall number space. The service is built for the native ABI.
        filter.push(jump(BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, 0, 1));
        filter.push(ret_errno(libc::EPERM));
    }

    for syscall in denied_syscalls() {
        filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, syscall as u32, 0, 1));
        filter.push(ret_errno(libc::EPERM));
    }
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    filter
}

fn socket_filter() -> Vec<libc::sock_filter> {
    let mut filter = arch_prelude();
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR));
    // 4: jump to the domain check for socket; 5: socketpair.
    filter.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_socket as u32,
        2,
        0,
    ));
    filter.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_socketpair as u32,
        1,
        0,
    ));
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    filter.push(stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARGS0));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 3, 0));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 2, 0));
    filter.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_UNIX as u32, 1, 0));
    filter.push(ret_errno(libc::EPERM));
    filter.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    filter
}

fn arch_prelude() -> Vec<libc::sock_filter> {
    vec![
        stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_ARCH),
        jump(BPF_JMP | BPF_JEQ | BPF_K, NATIVE_ARCH, 1, 0),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    ]
}

fn denied_syscalls() -> Vec<i64> {
    let mut calls = vec![
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_process_madvise,
        libc::SYS_kcmp,
        libc::SYS_pidfd_getfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_setns,
        libc::SYS_unshare,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_nfsservctl,
        libc::SYS_syslog,
        libc::SYS_fanotify_init,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        calls.extend([libc::SYS_iopl, libc::SYS_ioperm, libc::SYS_modify_ldt]);
    }
    calls
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

fn ret_errno(errno: i32) -> libc::sock_filter {
    stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (errno as u32 & 0xffff))
}

fn install(filter: &[libc::sock_filter]) -> Result<(), SandboxError> {
    let len = u16::try_from(filter.len())
        .map_err(|_| SandboxError::Setup("seccomp filter is too long".to_owned()))?;
    let mut program = libc::sock_fprog {
        len,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: the program points to a live, immutable filter array; PR_SET_SECCOMP
    // copies the filter before returning.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &mut program as *mut libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(if is_unavailable(&error) {
        SandboxError::Unsupported(format!("seccomp: {error}"))
    } else {
        SandboxError::Setup(format!("seccomp filter installation failed: {error}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_filter_has_an_arch_guard_and_allows_by_default() {
        let filter = deny_filter();
        assert!(filter.len() > 8);
        assert_eq!(filter[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH);
        assert_eq!(filter[1].code, BPF_JMP | BPF_JEQ | BPF_K);
        assert_eq!(filter[1].k, NATIVE_ARCH);
        assert_eq!(
            filter.last().map(|instruction| instruction.k),
            Some(SECCOMP_RET_ALLOW)
        );
    }

    #[test]
    fn socket_filter_rejects_non_inet_domains() {
        let filter = socket_filter();
        assert_eq!(filter[0].k, SECCOMP_DATA_ARCH);
        assert!(
            filter
                .iter()
                .any(|instruction| instruction.k == libc::AF_INET as u32)
        );
        assert!(
            filter
                .iter()
                .any(|instruction| instruction.k == libc::AF_UNIX as u32)
        );
        assert_eq!(
            filter.last().map(|instruction| instruction.k),
            Some(SECCOMP_RET_ALLOW)
        );
    }
}
