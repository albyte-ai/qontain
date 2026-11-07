//! Seccomp policies for the agent workload and for the per-agent VMM.
//!
//! A policy is a stack of BPF programs installed in order. The kernel runs
//! every program and keeps the most restrictive verdict; between two
//! `SECCOMP_RET_ERRNO` verdicts the most recently installed program wins.
//! The container policy relies on that: its allowlist answers ENOSYS for
//! anything unknown (so libc falls back, e.g. clone3 -> clone), and the deny
//! program installed after it turns known-dangerous calls and arguments into
//! EPERM.

use anyhow::{Result, anyhow};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};
use std::collections::BTreeMap;

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

/// Syscalls neither the agent nor the VMM may make: mounts and namespaces,
/// cross-process memory, kernel modules and kexec, eBPF, perf, io_uring,
/// keyrings, userfaultfd, clocks, reboot, swap, accounting.
const ALWAYS_DENIED: &[i64] = &[
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_userfaultfd,
    libc::SYS_open_by_handle_at,
    libc::SYS_fanotify_init,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_settimeofday,
    libc::SYS_adjtimex,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_personality,
    libc::SYS_syslog,
    libc::SYS_vhangup,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_iopl,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_ioperm,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_modify_ldt,
];

/// Additionally denied to the VMM: it never changes identity or runs another
/// program once the guest is configured.
const VMM_ONLY_DENIED: &[i64] = &[
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_setgroups,
    libc::SYS_capset,
    libc::SYS_execve,
    libc::SYS_execveat,
];

/// What an ordinary workload (shells, Python, Node, git, compilers) needs.
/// Everything here is either harmless without capabilities or confined to
/// the sandbox's own namespaces (SysV IPC, timers, signals to its own pids).
/// Calls with dangerous arguments (clone, socket, socketpair, ioctl) are
/// allowed here and narrowed by `container_arg_rules`.
const CONTAINER_ALLOWED: &[i64] = &[
    // Memory
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_mprotect,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_msync,
    libc::SYS_mincore,
    libc::SYS_madvise,
    libc::SYS_mlock,
    libc::SYS_mlock2,
    libc::SYS_munlock,
    libc::SYS_mlockall,
    libc::SYS_munlockall,
    libc::SYS_membarrier,
    libc::SYS_memfd_create,
    libc::SYS_pkey_alloc,
    libc::SYS_pkey_free,
    libc::SYS_pkey_mprotect,
    // File descriptors and I/O
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_preadv2,
    libc::SYS_pwritev2,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_fcntl,
    libc::SYS_ioctl,
    libc::SYS_lseek,
    libc::SYS_pipe2,
    libc::SYS_splice,
    libc::SYS_tee,
    libc::SYS_copy_file_range,
    libc::SYS_eventfd2,
    libc::SYS_signalfd4,
    libc::SYS_timerfd_create,
    libc::SYS_timerfd_settime,
    libc::SYS_timerfd_gettime,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    libc::SYS_inotify_rm_watch,
    libc::SYS_io_setup,
    libc::SYS_io_destroy,
    libc::SYS_io_submit,
    libc::SYS_io_cancel,
    libc::SYS_io_getevents,
    // Filesystem
    libc::SYS_openat,
    libc::SYS_newfstatat,
    libc::SYS_fstat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlinkat,
    libc::SYS_getdents64,
    libc::SYS_getcwd,
    libc::SYS_chdir,
    libc::SYS_fchdir,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_umask,
    libc::SYS_utimensat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_readahead,
    libc::SYS_flock,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_sync,
    libc::SYS_syncfs,
    libc::SYS_sync_file_range,
    libc::SYS_getxattr,
    libc::SYS_lgetxattr,
    libc::SYS_fgetxattr,
    libc::SYS_listxattr,
    libc::SYS_llistxattr,
    libc::SYS_flistxattr,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    // Processes, threads and sessions
    libc::SYS_clone,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_wait4,
    libc::SYS_waitid,
    libc::SYS_set_tid_address,
    libc::SYS_set_robust_list,
    libc::SYS_get_robust_list,
    libc::SYS_rseq,
    libc::SYS_futex,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_gettid,
    libc::SYS_getpgid,
    libc::SYS_setpgid,
    libc::SYS_getsid,
    libc::SYS_setsid,
    libc::SYS_prctl,
    libc::SYS_seccomp,
    libc::SYS_landlock_create_ruleset,
    libc::SYS_landlock_add_rule,
    libc::SYS_landlock_restrict_self,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_send_signal,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    libc::SYS_getpriority,
    libc::SYS_setpriority,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_setaffinity,
    libc::SYS_sched_getparam,
    libc::SYS_sched_getscheduler,
    libc::SYS_sched_get_priority_max,
    libc::SYS_sched_get_priority_min,
    libc::SYS_sched_rr_get_interval,
    libc::SYS_getcpu,
    libc::SYS_restart_syscall,
    // Credentials: without capabilities these only move between the ids
    // the process already has.
    libc::SYS_getuid,
    libc::SYS_getgid,
    libc::SYS_geteuid,
    libc::SYS_getegid,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_getgroups,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_setgroups,
    libc::SYS_capget,
    // Signals
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigpending,
    libc::SYS_rt_sigsuspend,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_sigaltstack,
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_tgkill,
    // Time
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_gettimeofday,
    libc::SYS_nanosleep,
    libc::SYS_getitimer,
    libc::SYS_setitimer,
    libc::SYS_timer_create,
    libc::SYS_timer_settime,
    libc::SYS_timer_gettime,
    libc::SYS_timer_getoverrun,
    libc::SYS_timer_delete,
    libc::SYS_times,
    // System information
    libc::SYS_uname,
    libc::SYS_sysinfo,
    libc::SYS_getrandom,
    // Sockets
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_shutdown,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    // SysV and POSIX IPC, private to the sandbox's IPC namespace
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmdt,
    libc::SYS_shmctl,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semctl,
    libc::SYS_semtimedop,
    libc::SYS_msgget,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_msgctl,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    libc::SYS_mq_timedsend,
    libc::SYS_mq_timedreceive,
    libc::SYS_mq_notify,
    libc::SYS_mq_getsetattr,
];

/// Per-architecture additions. On x86_64: sendfile and fadvise64 under
/// their x86 names, and the legacy calls aarch64 never had (its libcs use
/// the *at and *2 forms above), so the same policy holds on both.
#[cfg(target_arch = "x86_64")]
const CONTAINER_ALLOWED_ARCH: &[i64] = &[
    libc::SYS_sendfile,
    libc::SYS_fadvise64,
    libc::SYS_access,
    libc::SYS_alarm,
    libc::SYS_arch_prctl,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_creat,
    libc::SYS_dup2,
    libc::SYS_epoll_create,
    libc::SYS_epoll_wait,
    libc::SYS_eventfd,
    libc::SYS_fork,
    libc::SYS_futimesat,
    libc::SYS_getdents,
    libc::SYS_getpgrp,
    libc::SYS_getrlimit,
    libc::SYS_inotify_init,
    libc::SYS_lchown,
    libc::SYS_link,
    libc::SYS_lstat,
    libc::SYS_mkdir,
    libc::SYS_mknod,
    libc::SYS_open,
    libc::SYS_pause,
    libc::SYS_pipe,
    libc::SYS_poll,
    libc::SYS_readlink,
    libc::SYS_rename,
    libc::SYS_rmdir,
    libc::SYS_select,
    libc::SYS_setrlimit,
    libc::SYS_signalfd,
    libc::SYS_stat,
    libc::SYS_symlink,
    libc::SYS_time,
    libc::SYS_unlink,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_vfork,
];
/// The generic syscall table's sendfile and fadvise64, which the libc crate
/// does not name on aarch64.
#[cfg(target_arch = "aarch64")]
const CONTAINER_ALLOWED_ARCH: &[i64] = &[71, 223];

/// Socket families an agent may open. AF_NETLINK is limited to
/// NETLINK_ROUTE, which glibc's getaddrinfo (AI_ADDRCONFIG) and getifaddrs
/// read; changing routes or links through it needs CAP_NET_ADMIN, which the
/// agent never has. AF_PACKET, AF_VSOCK, AF_ALG and the rest are refused.
const ALLOWED_SOCKET_FAMILIES: &[libc::c_int] = &[
    libc::AF_UNIX,
    libc::AF_INET,
    libc::AF_INET6,
    libc::AF_NETLINK,
];

/// Terminal ioctls that inject input into, or reconfigure, a terminal the
/// agent shares with the host.
const DENIED_IOCTLS: &[libc::c_ulong] = &[libc::TIOCSTI as libc::c_ulong, libc::TIOCLINUX];

/// Namespace-creating clone flags.
const NAMESPACE_CLONE_FLAGS: &[libc::c_int] = &[
    libc::CLONE_NEWNS,
    libc::CLONE_NEWCGROUP,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
];

/// x86_64 syscall numbers with this bit set are x32-ABI calls. They pass an
/// architecture check (x32 reports AUDIT_ARCH_X86_64) yet match no rule for
/// the native number, which would let them slip through a deny-list.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// A seccomp policy: BPF programs installed in order.
pub struct Policy {
    programs: Vec<BpfProgram>,
}

impl Policy {
    /// The agent's policy: allowlist (unknown -> ENOSYS), then argument and
    /// known-dangerous denials (EPERM), then the x32 guard.
    pub fn container() -> Result<Self> {
        let allowed: Rules = CONTAINER_ALLOWED
            .iter()
            .chain(CONTAINER_ALLOWED_ARCH)
            .map(|&nr| (nr, vec![]))
            .collect();
        let mut denied = deny_rules(ALWAYS_DENIED);
        denied.extend(container_arg_rules()?);

        let mut programs = vec![
            compile(allowed, errno(libc::ENOSYS), SeccompAction::Allow)?,
            compile(denied, SeccompAction::Allow, errno(libc::EPERM))?,
        ];
        programs.extend(x32_guard());
        Ok(Self { programs })
    }

    /// The VMM's policy. Its virtio-fs passthrough makes a wide,
    /// guest-driven set of file calls, so this is a deny-list.
    pub fn vmm() -> Result<Self> {
        let mut denied = deny_rules(ALWAYS_DENIED);
        denied.extend(deny_rules(VMM_ONLY_DENIED));
        denied.insert(libc::SYS_clone, namespace_clone_rules()?);
        // clone3 passes its flags by pointer, which seccomp cannot read.
        // ENOSYS makes libc fall back to clone(), whose flags are checked.
        let clone3: Rules = BTreeMap::from([(libc::SYS_clone3, vec![])]);

        let mut programs = vec![
            compile(denied, SeccompAction::Allow, errno(libc::EPERM))?,
            compile(clone3, SeccompAction::Allow, errno(libc::ENOSYS))?,
        ];
        programs.extend(x32_guard());
        Ok(Self { programs })
    }

    /// Install on every thread of the calling process.
    pub fn apply(&self) -> Result<()> {
        for program in &self.programs {
            seccompiler::apply_filter_all_threads(program)
                .map_err(|e| anyhow!("Failed to apply seccomp filter: {e:?}"))?;
        }
        Ok(())
    }

    /// Install on the calling thread without allocating, for a forked
    /// child. Sets no_new_privs first. Returns the errno on failure.
    pub(crate) fn apply_after_fork(&self) -> Result<(), i32> {
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(crate::child::errno());
        }
        for program in &self.programs {
            let prog = libc::sock_fprog {
                len: program.len() as libc::c_ushort,
                filter: program.as_ptr() as *mut libc::sock_filter,
            };
            let ret = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    libc::SECCOMP_SET_MODE_FILTER,
                    0,
                    &prog as *const libc::sock_fprog,
                )
            };
            if ret != 0 {
                return Err(crate::child::errno());
            }
        }
        Ok(())
    }
}

/// Apply the agent policy to the calling process.
pub fn apply_container_seccomp_filter() -> Result<()> {
    Policy::container()?.apply()
}

/// Apply the VMM policy to the calling process (`qontain __krun-exec`).
pub fn apply_vmm_seccomp_filter() -> Result<()> {
    Policy::vmm()?.apply()
}

fn errno(code: i32) -> SeccompAction {
    SeccompAction::Errno(code as u32)
}

fn target_arch() -> Result<TargetArch> {
    std::env::consts::ARCH.try_into().map_err(|_| {
        anyhow!(
            "Unsupported architecture for seccomp: {}",
            std::env::consts::ARCH
        )
    })
}

fn compile(rules: Rules, mismatch: SeccompAction, matched: SeccompAction) -> Result<BpfProgram> {
    SeccompFilter::new(rules, mismatch, matched, target_arch()?)
        .map_err(|e| anyhow!("Failed to build seccomp filter: {e:?}"))?
        .try_into()
        .map_err(|e| anyhow!("Failed to compile seccomp BPF: {e:?}"))
}

/// Unconditional rules (an empty rule list matches any arguments).
fn deny_rules(syscalls: &[i64]) -> Rules {
    syscalls.iter().map(|&nr| (nr, vec![])).collect()
}

fn condition(
    arg: u8,
    len: SeccompCmpArgLen,
    op: SeccompCmpOp,
    value: u64,
) -> Result<SeccompCondition> {
    SeccompCondition::new(arg, len, op, value)
        .map_err(|e| anyhow!("Invalid seccomp condition: {e:?}"))
}

fn rule(conditions: Vec<SeccompCondition>) -> Result<SeccompRule> {
    SeccompRule::new(conditions).map_err(|e| anyhow!("Invalid seccomp rule: {e:?}"))
}

/// clone() rules matching any namespace flag; shared by both policies.
fn namespace_clone_rules() -> Result<Vec<SeccompRule>> {
    NAMESPACE_CLONE_FLAGS
        .iter()
        .map(|&flag| {
            let flag = flag as u64;
            rule(vec![condition(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )?])
        })
        .collect()
}

/// Denials that depend on arguments. Each rule is an AND of conditions and
/// a syscall matches if any of its rules does. `int` arguments are compared
/// as Dword (the low 32 bits), which is all the kernel reads, so stray high
/// bits cannot dodge a match.
fn container_arg_rules() -> Result<Rules> {
    use SeccompCmpArgLen::Dword;
    use SeccompCmpOp::{Eq, Ne};

    let family_not_allowed = ALLOWED_SOCKET_FAMILIES
        .iter()
        .map(|&family| condition(0, Dword, Ne, family as u64))
        .collect::<Result<Vec<_>>>()?;
    let netlink_not_route = vec![
        condition(0, Dword, Eq, libc::AF_NETLINK as u64)?,
        condition(2, Dword, Ne, libc::NETLINK_ROUTE as u64)?,
    ];
    let socket = vec![rule(family_not_allowed)?, rule(netlink_not_route)?];
    let socketpair = vec![rule(vec![condition(0, Dword, Ne, libc::AF_UNIX as u64)?])?];
    let ioctl = DENIED_IOCTLS
        .iter()
        .map(|&request| rule(vec![condition(1, Dword, Eq, request)?]))
        .collect::<Result<Vec<_>>>()?;

    Ok(BTreeMap::from([
        (libc::SYS_clone, namespace_clone_rules()?),
        // clone3 is answered ENOSYS by the allowlist; listing it here too
        // would turn that into EPERM and stop libc from falling back.
        (libc::SYS_socket, socket),
        (libc::SYS_socketpair, socketpair),
        (libc::SYS_ioctl, ioctl),
    ]))
}

/// EPERM for every x32-ABI syscall. Other architectures have no such alias.
#[cfg(target_arch = "x86_64")]
fn x32_guard() -> Option<BpfProgram> {
    use seccompiler::sock_filter;
    const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const BPF_JEQ_K: u16 = 0x05 | 0x10;
    const BPF_JGE_K: u16 = 0x05 | 0x30;
    const BPF_RET_K: u16 = 0x06;
    const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    // offsetof(struct seccomp_data, nr) and (.., arch)
    const NR_OFFSET: u32 = 0;
    const ARCH_OFFSET: u32 = 4;
    let insn = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    Some(vec![
        insn(BPF_LD_W_ABS, 0, 0, ARCH_OFFSET),
        // Another architecture: the other programs' arch checks apply.
        insn(BPF_JEQ_K, 0, 3, AUDIT_ARCH_X86_64),
        insn(BPF_LD_W_ABS, 0, 0, NR_OFFSET),
        insn(BPF_JGE_K, 0, 1, X32_SYSCALL_BIT),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::EPERM as u32),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ])
}

#[cfg(not(target_arch = "x86_64"))]
fn x32_guard() -> Option<BpfProgram> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_policies_compile() {
        let expected = if cfg!(target_arch = "x86_64") { 3 } else { 2 };
        assert_eq!(Policy::container().unwrap().programs.len(), expected);
        assert_eq!(Policy::vmm().unwrap().programs.len(), expected);
    }

    #[test]
    fn nothing_is_both_allowed_and_unconditionally_denied() {
        let allowed: std::collections::HashSet<i64> = CONTAINER_ALLOWED
            .iter()
            .chain(CONTAINER_ALLOWED_ARCH)
            .copied()
            .collect();
        for nr in ALWAYS_DENIED {
            assert!(!allowed.contains(nr), "syscall {nr} is allowed and denied");
        }
        assert_eq!(
            allowed.len(),
            CONTAINER_ALLOWED.len() + CONTAINER_ALLOWED_ARCH.len()
        );
        assert!(
            !allowed.contains(&libc::SYS_clone3),
            "clone3 must stay ENOSYS"
        );
    }
}
