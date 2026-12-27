//! Single-program seccomp filter for Kunato runtime processes.
//!
//! Installed once at the end of Stage 2 (after Landlock Stage 2 and
//! `PR_SET_DUMPABLE(0)`), so `landlock_*`, `seccomp`, `capset`, `listen`, and
//! `prctl(PR_SET_DUMPABLE, ...)` are all locked out for the rest of the
//! process lifetime.
//!
//! - Static musl builds default to a profile-scoped syscall **allowlist** and
//!   forbid `socket(AF_UNIX, ...)` (allowing only `socketpair(AF_UNIX, ...)`
//!   for Tokio's Unix signal wake pipe).
//! - Dynamically linked glibc builds default to a hardened **deny-list** and
//!   keep `socket(AF_UNIX, ...)` for `nss-resolve` compatibility.
//! - Both modes share the architecture guard, x32 guard (`KILL_PROCESS`),
//!   `clone3 -> ENOSYS`, `clone` namespace-flag block, `mmap`/`mprotect`
//!   `PROT_EXEC` (W^X) block, `socket`/`socketpair` family+type checks, and
//!   `prctl` option allowlist.

use std::io;

use crate::config::SandboxSeccompMode;

use super::bpf::Builder;
use super::{SandboxError, is_unavailable};

const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
// Little-endian x86_64 and aarch64 argument word offsets.
const SECCOMP_DATA_ARGS0_LO: u32 = 16;
const SECCOMP_DATA_ARGS0_HI: u32 = 20;
const SECCOMP_DATA_ARGS1_LO: u32 = 24;
const SECCOMP_DATA_ARGS2_LO: u32 = 32;
const SECCOMP_DATA_ARGS2_HI: u32 = 36;

const SECCOMP_RET_KILL_PROCESS: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const SECCOMP_RET_ERRNO: u32 = libc::SECCOMP_RET_ERRNO;
const SECCOMP_RET_ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

#[cfg(target_arch = "x86_64")]
const NATIVE_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const NATIVE_ARCH: u32 = 0xc000_00b7;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
const SYS_KEXEC_FILE_LOAD: i64 = libc::SYS_kexec_file_load;
// `libc` omits `SYS_kexec_file_load` on `aarch64-unknown-linux-musl`; Linux's
// asm-generic syscall table assigns it number 294.
#[cfg(all(target_arch = "aarch64", target_env = "musl"))]
const SYS_KEXEC_FILE_LOAD: i64 = 294;

/// Bitmask of all Linux `CLONE_NEW*` namespace creation flags:
/// `NEWTIME | NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET`.
const CLONE_NAMESPACE_FLAGS: u32 = 0x7e02_0080;

/// Low nibble of `socket(2)` / `socketpair(2)` `type` argument (masks out
/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC`).
const SOCK_TYPE_MASK: u32 = 0x0f;

const PROT_EXEC_BIT: u32 = libc::PROT_EXEC as u32;

const PR_GET_DUMPABLE: u32 = libc::PR_GET_DUMPABLE as u32;
const PR_SET_NAME: u32 = libc::PR_SET_NAME as u32;
const PR_GET_NAME: u32 = libc::PR_GET_NAME as u32;
const PR_GET_SECCOMP: u32 = libc::PR_GET_SECCOMP as u32;
const PR_GET_NO_NEW_PRIVS: u32 = libc::PR_GET_NO_NEW_PRIVS as u32;

/// Capability flags shaping the generated seccomp filter for one process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyscallProfile {
    pub network: bool,
    pub accept: bool,
    pub fs_write: bool,
    pub fchown: bool,
    pub allow_unix_socket: bool,
}

/// Non-destructive check for whether the kernel exposes seccomp.
pub(crate) fn probe() -> bool {
    // SAFETY: PR_GET_SECCOMP ignores trailing arguments and does not alter state.
    unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) >= 0 }
}

pub(crate) fn apply(
    mode: SandboxSeccompMode,
    profile: SyscallProfile,
) -> Result<SandboxSeccompMode, SandboxError> {
    let resolved = mode.resolve();
    let filter = build_filter(resolved, profile)?;
    install(&filter)?;
    Ok(resolved)
}

pub(crate) fn build_filter(
    mode: SandboxSeccompMode,
    profile: SyscallProfile,
) -> Result<Vec<libc::sock_filter>, SandboxError> {
    let resolved = mode.resolve();
    let mut b = Builder::new();

    let arch_ok = b.label();
    let kill = b.label();
    let allow = b.label();
    let deny_eperm = b.label();
    let deny_enosys = b.label();
    let check_clone = b.label();
    let check_socket = b.label();
    let check_socketpair = b.label();
    let check_prot_exec = b.label();
    let check_prctl = b.label();
    let main_table = b.label();

    // Architecture guard.
    b.ld_w_abs(SECCOMP_DATA_ARCH);
    b.jeq_k(NATIVE_ARCH, arch_ok);
    b.jmp(kill);

    b.bind(arch_ok);
    b.ld_w_abs(SECCOMP_DATA_NR);

    #[cfg(target_arch = "x86_64")]
    {
        // x32 shares AUDIT_ARCH_X86_64 with a distinct syscall numbering space.
        b.jset_k(X32_SYSCALL_BIT, kill);
    }

    // Return ENOSYS for clone3 so libc cleanly falls back to clone(2), whose
    // flags can be inspected without dereferencing user memory.
    b.jeq_k(libc::SYS_clone3 as u32, deny_enosys);
    b.jeq_k(libc::SYS_clone as u32, check_clone);
    b.jeq_k(libc::SYS_socket as u32, check_socket);
    b.jeq_k(libc::SYS_socketpair as u32, check_socketpair);
    b.jeq_k(libc::SYS_mmap as u32, check_prot_exec);
    b.jeq_k(libc::SYS_mprotect as u32, check_prot_exec);
    b.jeq_k(libc::SYS_prctl as u32, check_prctl);
    b.jmp(main_table);

    // `clone(flags, ...)`: block all CLONE_NEW* bits and any non-zero high word.
    b.bind(check_clone);
    b.ld_w_abs(SECCOMP_DATA_ARGS0_HI);
    b.jne_k(0, deny_eperm);
    b.ld_w_abs(SECCOMP_DATA_ARGS0_LO);
    b.jset_k(CLONE_NAMESPACE_FLAGS, deny_eperm);
    b.jmp(allow);

    // `socket(domain, type, protocol)`.
    b.bind(check_socket);
    if !profile.network {
        b.jmp(deny_eperm);
    } else {
        let inet_domain = b.label();
        let inet_stream = b.label();
        let inet_dgram = b.label();
        let unix_domain = b.label();
        let require_zero_proto = b.label();

        // Reject any non-zero high word on `protocol` (`args[2]`).
        b.ld_w_abs(SECCOMP_DATA_ARGS2_HI);
        b.jne_k(0, deny_eperm);

        b.ld_w_abs(SECCOMP_DATA_ARGS0_LO);
        b.jeq_k(libc::AF_INET as u32, inet_domain);
        b.jeq_k(libc::AF_INET6 as u32, inet_domain);
        if profile.allow_unix_socket {
            b.jeq_k(libc::AF_UNIX as u32, unix_domain);
        }
        b.jmp(deny_eperm);

        b.bind(inet_domain);
        b.ld_w_abs(SECCOMP_DATA_ARGS1_LO);
        b.and_k(SOCK_TYPE_MASK);
        b.jeq_k(libc::SOCK_STREAM as u32, inet_stream);
        b.jeq_k(libc::SOCK_DGRAM as u32, inet_dgram);
        b.jmp(deny_eperm);

        b.bind(inet_stream);
        b.ld_w_abs(SECCOMP_DATA_ARGS2_LO);
        b.jeq_k(0, allow);
        b.jeq_k(libc::IPPROTO_TCP as u32, allow);
        b.jmp(deny_eperm);

        b.bind(inet_dgram);
        b.ld_w_abs(SECCOMP_DATA_ARGS2_LO);
        b.jeq_k(0, allow);
        b.jeq_k(libc::IPPROTO_UDP as u32, allow);
        b.jmp(deny_eperm);

        b.bind(unix_domain);
        b.ld_w_abs(SECCOMP_DATA_ARGS1_LO);
        b.and_k(SOCK_TYPE_MASK);
        b.jeq_k(libc::SOCK_STREAM as u32, require_zero_proto);
        b.jeq_k(libc::SOCK_DGRAM as u32, require_zero_proto);
        b.jmp(deny_eperm);

        b.bind(require_zero_proto);
        b.ld_w_abs(SECCOMP_DATA_ARGS2_LO);
        b.jeq_k(0, allow);
        b.jmp(deny_eperm);
    }

    // `socketpair(domain, type, protocol, sv)` — only AF_UNIX stream/dgram
    // with protocol 0 for Tokio's Unix signal pipe.
    b.bind(check_socketpair);
    if !profile.network {
        b.jmp(deny_eperm);
    } else {
        let pair_type_ok = b.label();
        b.ld_w_abs(SECCOMP_DATA_ARGS2_HI);
        b.jne_k(0, deny_eperm);
        b.ld_w_abs(SECCOMP_DATA_ARGS0_LO);
        b.jne_k(libc::AF_UNIX as u32, deny_eperm);
        b.ld_w_abs(SECCOMP_DATA_ARGS1_LO);
        b.and_k(SOCK_TYPE_MASK);
        b.jeq_k(libc::SOCK_STREAM as u32, pair_type_ok);
        b.jeq_k(libc::SOCK_DGRAM as u32, pair_type_ok);
        b.jmp(deny_eperm);

        b.bind(pair_type_ok);
        b.ld_w_abs(SECCOMP_DATA_ARGS2_LO);
        b.jeq_k(0, allow);
        b.jmp(deny_eperm);
    }

    // `mmap` / `mprotect`: enforce W^X by denying PROT_EXEC.
    b.bind(check_prot_exec);
    b.ld_w_abs(SECCOMP_DATA_ARGS2_LO);
    b.jset_k(PROT_EXEC_BIT, deny_eperm);
    b.jmp(allow);

    // `prctl`: allow only thread naming and read-only state queries so
    // `PR_SET_DUMPABLE(1)` and additional `PR_SET_SECCOMP` filters are blocked.
    b.bind(check_prctl);
    b.ld_w_abs(SECCOMP_DATA_ARGS0_LO);
    b.jeq_k(PR_SET_NAME, allow);
    b.jeq_k(PR_GET_NAME, allow);
    b.jeq_k(PR_GET_DUMPABLE, allow);
    b.jeq_k(PR_GET_SECCOMP, allow);
    b.jeq_k(PR_GET_NO_NEW_PRIVS, allow);
    b.jmp(deny_eperm);

    // Main syscall number dispatch (accumulator still holds `seccomp_data.nr`).
    b.bind(main_table);
    match resolved {
        SandboxSeccompMode::Allowlist => {
            for nr in allowed_syscalls(profile) {
                b.jeq_k(nr as u32, allow);
            }
            b.jmp(deny_eperm);
        }
        SandboxSeccompMode::Denylist | SandboxSeccompMode::Auto => {
            for nr in denied_syscalls(profile) {
                b.jeq_k(nr as u32, deny_eperm);
            }
            b.jmp(allow);
        }
    }

    b.bind(allow);
    b.ret_k(SECCOMP_RET_ALLOW);

    b.bind(deny_eperm);
    b.ret_k(ret_errno(libc::EPERM));

    b.bind(deny_enosys);
    b.ret_k(ret_errno(libc::ENOSYS));

    b.bind(kill);
    b.ret_k(SECCOMP_RET_KILL_PROCESS);

    b.build()
}

fn allowed_syscalls(profile: SyscallProfile) -> Vec<i64> {
    // Hot-path syscalls are placed first for kernels without SECCOMP_CACHE.
    let mut calls = vec![
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_epoll_pwait,
        libc::SYS_epoll_pwait2,
        libc::SYS_epoll_ctl,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_close,
        libc::SYS_fcntl,
        libc::SYS_getrandom,
    ];

    if profile.network {
        calls.extend([
            libc::SYS_sendto,
            libc::SYS_recvfrom,
            libc::SYS_sendmsg,
            libc::SYS_recvmsg,
            libc::SYS_sendmmsg,
            libc::SYS_recvmmsg,
            libc::SYS_connect,
            // TCP bind is blocked by Landlock ABI 4 (except port 0 for RDAP
            // IPv4 fallback); UDP ephemeral port-0 bind is used by musl DNS.
            libc::SYS_bind,
            libc::SYS_shutdown,
            libc::SYS_setsockopt,
            libc::SYS_getsockopt,
            libc::SYS_getsockname,
            libc::SYS_getpeername,
        ]);
        if profile.accept {
            calls.push(libc::SYS_accept4);
            #[cfg(target_arch = "x86_64")]
            calls.push(libc::SYS_accept);
        }
    }

    // Core I/O, filesystem read/stat, memory, thread, signal, timer syscalls.
    calls.extend([
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_faccessat,
        libc::SYS_faccessat2,
        libc::SYS_readlinkat,
        libc::SYS_openat,
        libc::SYS_openat2,
        libc::SYS_getdents64,
        libc::SYS_getcwd,
        libc::SYS_dup,
        libc::SYS_dup3,
        libc::SYS_ioctl,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_mremap,
        libc::SYS_madvise,
        libc::SYS_membarrier,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_rseq,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getppid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_prlimit64,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_tgkill,
        libc::SYS_tkill,
        libc::SYS_restart_syscall,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_uname,
        libc::SYS_epoll_create1,
        libc::SYS_eventfd2,
        libc::SYS_pipe2,
        libc::SYS_timerfd_create,
        libc::SYS_timerfd_settime,
        libc::SYS_timerfd_gettime,
        libc::SYS_ppoll,
        libc::SYS_pselect6,
    ]);

    #[cfg(any(target_arch = "x86_64", target_env = "musl"))]
    calls.push(libc::SYS_getrlimit);

    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_epoll_wait,
        libc::SYS_open,
        libc::SYS_stat,
        libc::SYS_lstat,
        libc::SYS_access,
        libc::SYS_readlink,
        libc::SYS_dup2,
        libc::SYS_poll,
        libc::SYS_select,
        libc::SYS_nanosleep,
        libc::SYS_gettimeofday,
        libc::SYS_arch_prctl,
        libc::SYS_pipe,
        libc::SYS_eventfd,
    ]);

    if profile.fs_write {
        calls.extend([
            libc::SYS_unlinkat,
            libc::SYS_renameat2,
            libc::SYS_fsync,
            libc::SYS_fdatasync,
            libc::SYS_ftruncate,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_mkdirat,
            libc::SYS_flock,
        ]);
        #[cfg(any(target_arch = "x86_64", target_env = "musl"))]
        calls.push(libc::SYS_renameat);
        #[cfg(target_arch = "x86_64")]
        calls.extend([
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_chmod,
            libc::SYS_mkdir,
        ]);
        if profile.fchown {
            calls.push(libc::SYS_fchown);
        }
    }

    calls
}

fn denied_syscalls(profile: SyscallProfile) -> Vec<i64> {
    let mut calls = vec![
        // Execution & sandbox self-modification.
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_restrict_self,
        libc::SYS_seccomp,
        // Listeners & privilege changes (all listeners are already bound).
        libc::SYS_listen,
        libc::SYS_capset,
        libc::SYS_setuid,
        libc::SYS_setgid,
        libc::SYS_setreuid,
        libc::SYS_setregid,
        libc::SYS_setresuid,
        libc::SYS_setresgid,
        libc::SYS_setfsuid,
        libc::SYS_setfsgid,
        libc::SYS_setgroups,
        // Cross-process inspection.
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_process_madvise,
        libc::SYS_kcmp,
        libc::SYS_pidfd_getfd,
        // High-value kernel interfaces & exploit primitives.
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_memfd_create,
        libc::SYS_memfd_secret,
        // Memory protection keys: block `pkey_mprotect` so Denylist mode
        // cannot bypass the `mmap`/`mprotect` `PROT_EXEC` W^X check.
        libc::SYS_pkey_mprotect,
        libc::SYS_pkey_alloc,
        libc::SYS_pkey_free,
        libc::SYS_personality,
        libc::SYS_vmsplice,
        libc::SYS_splice,
        libc::SYS_tee,
        // SysV IPC & POSIX message queues.
        libc::SYS_msgget,
        libc::SYS_msgsnd,
        libc::SYS_msgrcv,
        libc::SYS_msgctl,
        libc::SYS_shmget,
        libc::SYS_shmat,
        libc::SYS_shmdt,
        libc::SYS_shmctl,
        libc::SYS_semget,
        libc::SYS_semop,
        libc::SYS_semtimedop,
        libc::SYS_semctl,
        libc::SYS_mq_open,
        libc::SYS_mq_unlink,
        libc::SYS_mq_timedsend,
        libc::SYS_mq_timedreceive,
        libc::SYS_mq_notify,
        libc::SYS_mq_getsetattr,
        // Mounts, roots, namespaces.
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_mount_setattr,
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
        // File handles, keyrings, modules, reboot.
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        SYS_KEXEC_FILE_LOAD,
        libc::SYS_reboot,
        // System & memory administration, unused watchers.
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_acct,
        libc::SYS_syslog,
        libc::SYS_quotactl,
        libc::SYS_quotactl_fd,
        libc::SYS_move_pages,
        libc::SYS_mbind,
        libc::SYS_set_mempolicy,
        libc::SYS_migrate_pages,
        libc::SYS_clock_settime,
        libc::SYS_settimeofday,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_fanotify_init,
        libc::SYS_fanotify_mark,
        libc::SYS_inotify_init1,
    ];

    if !profile.network {
        calls.extend([libc::SYS_connect, libc::SYS_bind, libc::SYS_accept4]);
        #[cfg(target_arch = "x86_64")]
        calls.push(libc::SYS_accept);
    } else if !profile.accept {
        calls.push(libc::SYS_accept4);
        #[cfg(target_arch = "x86_64")]
        calls.push(libc::SYS_accept);
    }

    #[cfg(target_arch = "x86_64")]
    calls.extend([
        libc::SYS_fork,
        libc::SYS_vfork,
        libc::SYS_inotify_init,
        libc::SYS_nfsservctl,
        libc::SYS_lookup_dcookie,
        libc::SYS_uselib,
        libc::SYS_iopl,
        libc::SYS_ioperm,
        libc::SYS_modify_ldt,
    ]);

    calls
}

fn ret_errno(errno: i32) -> u32 {
    SECCOMP_RET_ERRNO | (errno as u32 & 0xffff)
}

fn install(filter: &[libc::sock_filter]) -> Result<(), SandboxError> {
    let len = u16::try_from(filter.len())
        .map_err(|_| SandboxError::Setup("seccomp filter is too long".to_owned()))?;
    let mut program = libc::sock_fprog {
        len,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `program` points to an immutable filter slice; `PR_SET_SECCOMP`
    // copies the BPF instructions into the kernel before returning.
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
    use super::super::bpf::{SeccompData, eval};
    use super::*;

    const MUSL_RO_PROXY: SyscallProfile = SyscallProfile {
        network: true,
        accept: true,
        fs_write: false,
        fchown: false,
        allow_unix_socket: false,
    };

    const GNU_RW_CONSOLE: SyscallProfile = SyscallProfile {
        network: true,
        accept: true,
        fs_write: true,
        fchown: false,
        allow_unix_socket: true,
    };

    const EDR_OFFLINE: SyscallProfile = SyscallProfile {
        network: false,
        accept: false,
        fs_write: false,
        fchown: false,
        allow_unix_socket: false,
    };

    #[test]
    fn evaluates_shared_guards_in_both_modes() {
        let eperm = ret_errno(libc::EPERM);
        let enosys = ret_errno(libc::ENOSYS);
        for mode in [SandboxSeccompMode::Allowlist, SandboxSeccompMode::Denylist] {
            let filter = build_filter(mode, MUSL_RO_PROXY).expect("build");

            // Wrong arch kills.
            assert_eq!(
                eval(&filter, &SeccompData::new(0xdead_beef, libc::SYS_read)),
                SECCOMP_RET_KILL_PROCESS
            );
            #[cfg(target_arch = "x86_64")]
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, i64::from(X32_SYSCALL_BIT))
                ),
                SECCOMP_RET_KILL_PROCESS
            );

            // clone3 -> ENOSYS; clone with CLONE_NEWUSER or high bits -> EPERM; thread clone -> ALLOW.
            assert_eq!(
                eval(&filter, &SeccompData::new(NATIVE_ARCH, libc::SYS_clone3)),
                enosys
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_clone).with_args([
                        0x1000_0000, // CLONE_NEWUSER
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_clone).with_args([
                        1u64 << 40,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_clone).with_args([
                        (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                SECCOMP_RET_ALLOW
            );

            // socket family & type filtering.
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                        libc::AF_INET as u64,
                        (libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                        libc::AF_INET as u64,
                        libc::SOCK_RAW as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                        libc::AF_UNIX as u64,
                        libc::SOCK_STREAM as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                        libc::AF_NETLINK as u64,
                        libc::SOCK_DGRAM as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socketpair).with_args([
                        libc::AF_UNIX as u64,
                        (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socketpair).with_args([
                        libc::AF_INET as u64,
                        libc::SOCK_STREAM as u64,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );

            // W^X: PROT_EXEC denied on mmap and mprotect.
            for nr in [libc::SYS_mmap, libc::SYS_mprotect] {
                assert_eq!(
                    eval(
                        &filter,
                        &SeccompData::new(NATIVE_ARCH, nr).with_args([
                            0,
                            4096,
                            (libc::PROT_READ | libc::PROT_EXEC) as u64,
                            0,
                            0,
                            0,
                        ])
                    ),
                    eperm
                );
                assert_eq!(
                    eval(
                        &filter,
                        &SeccompData::new(NATIVE_ARCH, nr).with_args([
                            0,
                            4096,
                            (libc::PROT_READ | libc::PROT_WRITE) as u64,
                            0,
                            0,
                            0,
                        ])
                    ),
                    SECCOMP_RET_ALLOW
                );
            }

            // prctl locks PR_SET_DUMPABLE and PR_SET_SECCOMP while allowing PR_SET_NAME.
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_prctl).with_args([
                        PR_SET_NAME as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_prctl).with_args([
                        libc::PR_SET_DUMPABLE as u64,
                        1,
                        0,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );

            // Dangerous and post-setup syscalls blocked.
            for nr in [
                libc::SYS_execve,
                libc::SYS_execveat,
                SYS_KEXEC_FILE_LOAD,
                libc::SYS_landlock_create_ruleset,
                libc::SYS_landlock_add_rule,
                libc::SYS_landlock_restrict_self,
                libc::SYS_seccomp,
                libc::SYS_listen,
                libc::SYS_capset,
                libc::SYS_io_uring_setup,
                libc::SYS_ptrace,
                libc::SYS_bpf,
                libc::SYS_userfaultfd,
                libc::SYS_unshare,
                libc::SYS_setns,
                libc::SYS_vmsplice,
                libc::SYS_msgget,
                libc::SYS_memfd_create,
                libc::SYS_personality,
            ] {
                assert_eq!(
                    eval(&filter, &SeccompData::new(NATIVE_ARCH, nr)),
                    eperm,
                    "syscall {nr} must be denied in mode {mode:?}"
                );
            }
        }
    }

    #[test]
    fn allowlist_restricts_writes_and_network_by_profile() {
        let eperm = ret_errno(libc::EPERM);
        let ro_proxy = build_filter(SandboxSeccompMode::Allowlist, MUSL_RO_PROXY).expect("ro");
        assert_eq!(
            eval(&ro_proxy, &SeccompData::new(NATIVE_ARCH, libc::SYS_read)),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(
                &ro_proxy,
                &SeccompData::new(NATIVE_ARCH, libc::SYS_unlinkat)
            ),
            eperm
        );
        assert_eq!(
            eval(
                &ro_proxy,
                &SeccompData::new(NATIVE_ARCH, libc::SYS_renameat2)
            ),
            eperm
        );
        assert_eq!(
            eval(&ro_proxy, &SeccompData::new(NATIVE_ARCH, libc::SYS_kill)),
            eperm
        );

        let console = build_filter(SandboxSeccompMode::Allowlist, GNU_RW_CONSOLE).expect("console");
        assert_eq!(
            eval(&console, &SeccompData::new(NATIVE_ARCH, libc::SYS_unlinkat)),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval(
                &console,
                &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                    libc::AF_UNIX as u64,
                    libc::SOCK_STREAM as u64,
                    0,
                    0,
                    0,
                    0,
                ])
            ),
            SECCOMP_RET_ALLOW
        );

        let edr = build_filter(SandboxSeccompMode::Allowlist, EDR_OFFLINE).expect("edr");
        assert_eq!(
            eval(
                &edr,
                &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                    libc::AF_INET as u64,
                    libc::SOCK_STREAM as u64,
                    0,
                    0,
                    0,
                    0,
                ])
            ),
            eperm
        );
        assert_eq!(
            eval(&edr, &SeccompData::new(NATIVE_ARCH, libc::SYS_connect)),
            eperm
        );
    }

    #[test]
    fn pkey_syscalls_and_non_tcp_udp_socket_protocols_are_denied() {
        let eperm = ret_errno(libc::EPERM);
        for mode in [SandboxSeccompMode::Allowlist, SandboxSeccompMode::Denylist] {
            let filter = build_filter(mode, GNU_RW_CONSOLE).expect("build");

            // Memory protection key syscalls must be denied in both modes so
            // Denylist mode cannot bypass PROT_EXEC W^X via pkey_mprotect.
            for nr in [
                libc::SYS_pkey_mprotect,
                libc::SYS_pkey_alloc,
                libc::SYS_pkey_free,
            ] {
                assert_eq!(
                    eval(&filter, &SeccompData::new(NATIVE_ARCH, nr)),
                    eperm,
                    "pkey syscall {nr} must be denied in {mode:?}"
                );
            }

            // Explicit TCP/UDP and default 0 protocols are allowed on matching types.
            for (domain, sock_type, proto) in [
                (libc::AF_INET, libc::SOCK_STREAM, 0),
                (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP),
                (libc::AF_INET6, libc::SOCK_STREAM, libc::IPPROTO_TCP),
                (libc::AF_INET, libc::SOCK_DGRAM, 0),
                (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
                (libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
                (libc::AF_UNIX, libc::SOCK_STREAM, 0),
            ] {
                assert_eq!(
                    eval(
                        &filter,
                        &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                            domain as u64,
                            (sock_type | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u64,
                            proto as u64,
                            0,
                            0,
                            0,
                        ])
                    ),
                    SECCOMP_RET_ALLOW,
                    "expected ALLOW for ({domain}, {sock_type}, {proto}) in {mode:?}"
                );
            }

            // MPTCP (262), SCTP (132), ICMP (1), ICMPv6 (58), mismatched proto,
            // non-zero AF_UNIX proto, and non-zero high word must be denied.
            for (domain, sock_type, proto) in [
                (libc::AF_INET, libc::SOCK_STREAM, 262u64), // IPPROTO_MPTCP
                (libc::AF_INET6, libc::SOCK_STREAM, 262u64),
                (libc::AF_INET, libc::SOCK_STREAM, 132u64), // IPPROTO_SCTP
                (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP as u64),
                (
                    libc::AF_INET6,
                    libc::SOCK_DGRAM,
                    libc::IPPROTO_ICMPV6 as u64,
                ),
                (libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_UDP as u64),
                (libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_TCP as u64),
                (libc::AF_UNIX, libc::SOCK_STREAM, 1u64),
                (libc::AF_INET, libc::SOCK_STREAM, (1u64 << 32) | 6u64),
            ] {
                assert_eq!(
                    eval(
                        &filter,
                        &SeccompData::new(NATIVE_ARCH, libc::SYS_socket).with_args([
                            domain as u64,
                            sock_type as u64,
                            proto,
                            0,
                            0,
                            0,
                        ])
                    ),
                    eperm,
                    "expected EPERM for ({domain}, {sock_type}, {proto}) in {mode:?}"
                );
            }

            // socketpair must also require protocol == 0.
            assert_eq!(
                eval(
                    &filter,
                    &SeccompData::new(NATIVE_ARCH, libc::SYS_socketpair).with_args([
                        libc::AF_UNIX as u64,
                        libc::SOCK_STREAM as u64,
                        1,
                        0,
                        0,
                        0,
                    ])
                ),
                eperm
            );
        }
    }
}
