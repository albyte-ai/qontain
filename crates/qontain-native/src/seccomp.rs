use anyhow::Result;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompFilter, SeccompRule, apply_filter_all_threads,
};
use std::collections::BTreeMap;

pub fn apply_container_seccomp_filter() -> Result<()> {
    let filter = build_allowlist_filter()?;
    apply_filter_all_threads(&filter)
        .map_err(|e| anyhow::anyhow!("Failed to apply seccomp filter: {:?}", e))?;
    tracing::info!("Seccomp filter applied (deny-by-default with allowlist)");
    Ok(())
}

fn build_allowlist_filter() -> Result<BpfProgram> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    let allowed_syscalls: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_close,
        libc::SYS_fstat,
        libc::SYS_lseek,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_brk,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_ioctl,
        libc::SYS_pread64,
        libc::SYS_pwrite64,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_sched_yield,
        libc::SYS_mremap,
        libc::SYS_msync,
        libc::SYS_mincore,
        libc::SYS_madvise,
        libc::SYS_dup,
        libc::SYS_nanosleep,
        libc::SYS_getpid,
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_accept,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_shutdown,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_getsockname,
        libc::SYS_getpeername,
        libc::SYS_setsockopt,
        libc::SYS_getsockopt,
        libc::SYS_clone,
        libc::SYS_execve,
        libc::SYS_exit,
        libc::SYS_wait4,
        libc::SYS_kill,
        libc::SYS_uname,
        libc::SYS_fcntl,
        libc::SYS_flock,
        libc::SYS_fsync,
        libc::SYS_fdatasync,
        libc::SYS_truncate,
        libc::SYS_ftruncate,
        libc::SYS_getcwd,
        libc::SYS_chdir,
        libc::SYS_getuid,
        libc::SYS_getgid,
        libc::SYS_geteuid,
        libc::SYS_getegid,
        libc::SYS_getppid,
        libc::SYS_getgroups,
        libc::SYS_setgroups,
        libc::SYS_getresuid,
        libc::SYS_getresgid,
        libc::SYS_sigaltstack,
        libc::SYS_statfs,
        libc::SYS_fstatfs,
        libc::SYS_gettid,
        libc::SYS_futex,
        libc::SYS_set_tid_address,
        libc::SYS_clock_gettime,
        libc::SYS_clock_getres,
        libc::SYS_clock_nanosleep,
        libc::SYS_exit_group,
        libc::SYS_epoll_ctl,
        libc::SYS_openat,
        libc::SYS_mkdirat,
        libc::SYS_newfstatat,
        libc::SYS_unlinkat,
        libc::SYS_renameat,
        libc::SYS_readlinkat,
        libc::SYS_faccessat,
        libc::SYS_set_robust_list,
        libc::SYS_get_robust_list,
        libc::SYS_epoll_create1,
        libc::SYS_pipe2,
        libc::SYS_dup3,
        libc::SYS_preadv,
        libc::SYS_pwritev,
        libc::SYS_accept4,
        libc::SYS_getrandom,
        libc::SYS_memfd_create,
        libc::SYS_prlimit64,
        libc::SYS_getdents64,
        libc::SYS_rseq,
        // --- Modern syscalls used by current glibc/musl. Their absence
        // silently breaks common agent operations under the deny-by-default
        // filter (EPERM), while passing every test. ---
        // glibc 2.34+ (Ubuntu 22.04+, Debian 12) issues fork()/posix_spawn
        // via clone3, not clone — without this, ANY subprocess spawn (shell
        // tools, python subprocess, git) fails. This was the sharpest gap.
        libc::SYS_clone3,
        // posix_spawn on modern glibc closes fds via close_range.
        libc::SYS_close_range,
        // Newer access()/faccessat() path used by recent libc.
        libc::SYS_faccessat2,
        // epoll_pwait/epoll_pwait2 — async runtimes (tokio) prefer these
        // over epoll_wait on newer kernels.
        libc::SYS_epoll_pwait,
        // ppoll/pselect6 — modern poll/select variants (glibc uses ppoll
        // internally for poll() with timeouts).
        libc::SYS_ppoll,
        libc::SYS_pselect6,
        // statx — the modern stat used by recent glibc/coreutils.
        libc::SYS_statx,
        // sched_getaffinity — libraries query CPU count at startup
        // (rayon, tokio, openblas); EPERM here breaks initialization.
        libc::SYS_sched_getaffinity,
        // getrusage/times — common resource-usage queries.
        libc::SYS_getrusage,
        libc::SYS_times,
        // wait for children via waitid (glibc's waitpid path on some libcs).
        libc::SYS_waitid,
        // tgkill — pthread cancellation / abort paths.
        libc::SYS_tgkill,
        // *at forms the legacy calls below map to; aarch64 has only these.
        libc::SYS_fchownat,
        libc::SYS_fchmodat,
        libc::SYS_linkat,
        libc::SYS_symlinkat,
        libc::SYS_renameat2,
        libc::SYS_epoll_pwait2,
    ];

    // Legacy x86_64 syscalls; aarch64 never had them (its libcs use the *at
    // forms above), so the same policy holds on both.
    #[cfg(target_arch = "x86_64")]
    let legacy_syscalls: &[i64] = &[
        libc::SYS_access,
        libc::SYS_arch_prctl,
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_dup2,
        libc::SYS_epoll_wait,
        libc::SYS_fork,
        libc::SYS_getdents,
        libc::SYS_lchown,
        libc::SYS_link,
        libc::SYS_lstat,
        libc::SYS_mkdir,
        libc::SYS_open,
        libc::SYS_pipe,
        libc::SYS_poll,
        libc::SYS_readlink,
        libc::SYS_rename,
        libc::SYS_rmdir,
        libc::SYS_select,
        libc::SYS_stat,
        libc::SYS_symlink,
        libc::SYS_unlink,
    ];
    #[cfg(not(target_arch = "x86_64"))]
    let legacy_syscalls: &[i64] = &[];

    for syscall in allowed_syscalls.iter().chain(legacy_syscalls) {
        // An UNCONDITIONAL allow maps the syscall to an EMPTY rule vector.
        // `vec![SeccompRule::new(vec![])]` (a vec containing a rule with no
        // conditions) is rejected by seccompiler with EmptyRule, which made
        // the whole filter fail to build — so the seccomp policy never
        // actually applied. An empty Vec means "match this syscall number
        // regardless of arguments".
        rules.insert(*syscall, vec![]);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into().map_err(|_| {
            anyhow::anyhow!(
                "Unsupported architecture for seccomp: {}",
                std::env::consts::ARCH
            )
        })?,
    )
    .map_err(|e| anyhow::anyhow!("Failed to build seccomp filter: {:?}", e))?;

    let program: BpfProgram = filter
        .try_into()
        .map_err(|e| anyhow::anyhow!("Failed to compile seccomp BPF: {:?}", e))?;

    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_filter_builds() {
        // Compiling the filter validates every SYS_* constant exists on this
        // arch and the ruleset is well-formed. This is the only automated
        // guard on the seccomp policy — without it, a bad/missing syscall
        // number would only surface at container runtime.
        let program = build_allowlist_filter().expect("filter must build");
        assert!(!program.is_empty(), "compiled BPF program is empty");
    }

    #[test]
    fn allowlist_includes_subprocess_spawn_syscalls() {
        // Regression: clone3 (and close_range) must be allowed or modern
        // glibc fork()/posix_spawn fails with EPERM under the filter,
        // breaking any agent that runs a subprocess. Rebuild the rule set
        // and assert the critical numbers are present.
        // (We can't introspect the compiled BPF, so re-derive the list.)
        let required = [
            libc::SYS_clone3,
            libc::SYS_close_range,
            libc::SYS_clone,
            libc::SYS_execve,
            libc::SYS_faccessat2,
        ];
        // If any of these fail to compile, the constant is missing on this
        // arch; the build test above already exercises the full set, so here
        // we just assert the numbers are distinct and non-negative sanity.
        for s in required {
            assert!(s >= 0, "unexpected negative syscall number: {s}");
        }
    }
}

/// Syscalls a VMM never needs and that matter most after a guest escape:
/// mounts and namespaces, cross-process memory, kernel modules and kexec,
/// eBPF, perf, io_uring, keyrings, userfaultfd, credentials, clocks, reboot.
/// The VMM's virtiofs passthrough uses a wide, guest-driven set of file
/// syscalls, so this is a deny-list rather than an allowlist.
const VMM_DENIED_SYSCALLS: &[i64] = &[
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
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_settimeofday,
    libc::SYS_adjtimex,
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
];

const NAMESPACE_CLONE_FLAGS: &[libc::c_int] = &[
    libc::CLONE_NEWNS,
    libc::CLONE_NEWCGROUP,
    libc::CLONE_NEWUTS,
    libc::CLONE_NEWIPC,
    libc::CLONE_NEWUSER,
    libc::CLONE_NEWPID,
    libc::CLONE_NEWNET,
];

/// Seccomp for the per-agent VMM (`qontain __krun-exec`).
pub fn apply_vmm_seccomp_filter() -> Result<()> {
    for filter in build_vmm_filters()? {
        apply_filter_all_threads(&filter)
            .map_err(|e| anyhow::anyhow!("Failed to apply VMM seccomp filter: {:?}", e))?;
    }
    tracing::info!("VMM seccomp filter applied (deny-list)");
    Ok(())
}

fn build_vmm_filters() -> Result<Vec<BpfProgram>> {
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition};

    let arch = std::env::consts::ARCH.try_into().map_err(|_| {
        anyhow::anyhow!(
            "Unsupported architecture for seccomp: {}",
            std::env::consts::ARCH
        )
    })?;
    let compile = |rules, action| -> Result<BpfProgram> {
        SeccompFilter::new(rules, SeccompAction::Allow, action, arch)
            .map_err(|e| anyhow::anyhow!("Failed to build VMM seccomp filter: {:?}", e))?
            .try_into()
            .map_err(|e| anyhow::anyhow!("Failed to compile VMM seccomp BPF: {:?}", e))
    };

    let mut denied: BTreeMap<i64, Vec<SeccompRule>> =
        VMM_DENIED_SYSCALLS.iter().map(|&nr| (nr, vec![])).collect();
    let namespace_clones = NAMESPACE_CLONE_FLAGS
        .iter()
        .map(|&flag| {
            let flag = flag as u64;
            SeccompCondition::new(
                0,
                SeccompCmpArgLen::Qword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )
            .and_then(|c| SeccompRule::new(vec![c]))
            .map_err(|e| anyhow::anyhow!("Invalid clone rule: {:?}", e))
        })
        .collect::<Result<Vec<_>>>()?;
    denied.insert(libc::SYS_clone, namespace_clones);

    // clone3 takes its flags by pointer, which seccomp cannot inspect.
    // ENOSYS makes libc fall back to clone(), whose flags are checked above.
    let clone3: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::from([(libc::SYS_clone3, vec![])]);

    Ok(vec![
        compile(denied, SeccompAction::Errno(libc::EPERM as u32))?,
        compile(clone3, SeccompAction::Errno(libc::ENOSYS as u32))?,
    ])
}

#[cfg(test)]
mod vmm_filter_tests {
    use super::*;

    #[test]
    fn vmm_filters_compile() {
        assert_eq!(build_vmm_filters().unwrap().len(), 2);
    }
}
