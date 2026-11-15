//! The seccomp policies must enforce at runtime, not merely compile. Each
//! test applies a policy in a fresh copy of this test binary that runs only
//! that test (so it can never affect the test runner) and probes syscalls
//! there; its exit code names the first check that failed, 0 meaning all
//! held. Seccomp needs neither root nor cgroups (no_new_privs is set
//! first), so these run anywhere Linux does.

#![cfg(target_os = "linux")]

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Set in the copy of this binary that runs a probe.
const PROBE_ENV: &str = "QONTAIN_SECCOMP_PROBE";
/// A probe's exit status when every check held: not 0, which the copy
/// would also return had it run no test at all.
const PROBE_HELD: i32 = 77;

/// Run `checks` after applying a policy, in a copy of this binary running
/// only `test`, and panic with the failing check's number. Not a fork of
/// the harness: the checks start threads and processes, and a forked child
/// of a multi-threaded process can block forever on a lock another thread
/// held at the fork.
fn probe(test: &str, apply: fn() -> anyhow::Result<()>, checks: fn() -> i32) {
    if std::env::var_os(PROBE_ENV).is_some() {
        let code = if apply().is_err() { 100 } else { checks() };
        std::process::exit(if code == 0 { PROBE_HELD } else { code });
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1"])
        .env(PROBE_ENV, "1")
        .status()
        .unwrap();
    assert!(
        status.code().is_some(),
        "probe was killed ({status}) instead of getting an errno"
    );
    assert_eq!(
        status.code(),
        Some(PROBE_HELD),
        "seccomp check failed (see exit code)"
    );
}

/// `ret` is -1 with errno `expected`.
fn fails_with(ret: i64, expected: i32) -> bool {
    ret == -1 && errno() == expected
}

fn container() -> anyhow::Result<()> {
    qontain_native::seccomp::apply_container_seccomp_filter()
}

fn vmm() -> anyhow::Result<()> {
    qontain_native::seccomp::apply_vmm_seccomp_filter()
}

fn raw_clone(flags: libc::c_int) -> i64 {
    // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
    unsafe {
        libc::syscall(
            libc::SYS_clone,
            (flags | libc::SIGCHLD) as libc::c_ulong,
            0,
            0,
            0,
            0,
        )
    }
}

/// Spawning threads and processes still works: clone3 answers ENOSYS and
/// libc falls back to clone.
fn threads_and_processes_work() -> bool {
    if std::thread::spawn(|| 7).join().ok() != Some(7) {
        return false;
    }
    std::process::Command::new("/bin/true")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn container_policy_blocks_nested_namespaces() {
    probe(
        "container_policy_blocks_nested_namespaces",
        container,
        || {
            for flag in [
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWNET,
                libc::CLONE_NEWNS,
                libc::CLONE_NEWPID,
            ] {
                if !fails_with(raw_clone(flag), libc::EPERM) {
                    return 1;
                }
            }
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::unshare(libc::CLONE_NEWUSER) }.into(),
                libc::EPERM,
            ) {
                return 2;
            }
            // Flags behind a pointer cannot be checked: ENOSYS so libc falls back.
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) },
                libc::ENOSYS,
            ) {
                return 3;
            }
            if !threads_and_processes_work() {
                return 4;
            }
            0
        },
    );
}

#[test]
fn container_policy_limits_socket_families() {
    probe("container_policy_limits_socket_families", container, || {
        let socket =
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            |family, kind, protocol| unsafe { libc::socket(family, kind, protocol) } as i64;
        // Without the filter most of these succeed unprivileged (netlink
        // audit and uevent, AF_ALG, AF_VSOCK where loaded).
        for (family, kind, protocol) in [
            (
                libc::AF_PACKET,
                libc::SOCK_DGRAM,
                (libc::ETH_P_ALL as u16).to_be() as i32,
            ),
            (libc::AF_VSOCK, libc::SOCK_STREAM, 0),
            (libc::AF_ALG, libc::SOCK_SEQPACKET, 0),
            (libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_AUDIT),
            (
                libc::AF_NETLINK,
                libc::SOCK_RAW,
                libc::NETLINK_KOBJECT_UEVENT,
            ),
        ] {
            if !fails_with(socket(family, kind, protocol), libc::EPERM) {
                return 1;
            }
        }
        // High bits in the int argument must not dodge the check.
        // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
        let packet_high_bits = unsafe {
            libc::syscall(
                libc::SYS_socket,
                (1u64 << 32) | libc::AF_PACKET as u64,
                libc::SOCK_RAW,
                0,
            )
        };
        if !fails_with(packet_high_bits, libc::EPERM) {
            return 2;
        }
        // getaddrinfo and getifaddrs need NETLINK_ROUTE.
        for (family, kind, protocol) in [
            (libc::AF_INET, libc::SOCK_STREAM, 0),
            (libc::AF_INET6, libc::SOCK_DGRAM, 0),
            (libc::AF_UNIX, libc::SOCK_STREAM, 0),
            (libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
        ] {
            let fd = socket(family, kind, protocol);
            if fd < 0 {
                return 3;
            }
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            unsafe { libc::close(fd as i32) };
        }
        let mut pair = [0; 2];
        // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) } != 0
        {
            return 4;
        }
        if !fails_with(
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            unsafe { libc::socketpair(libc::AF_INET, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) }
                .into(),
            libc::EPERM,
        ) {
            return 5;
        }
        0
    });
}

#[test]
fn container_policy_blocks_terminal_injection() {
    probe(
        "container_policy_blocks_terminal_injection",
        container,
        || {
            let byte = b'x';
            for request in [libc::TIOCSTI, libc::TIOCLINUX, (1 << 32) | libc::TIOCSTI] {
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                let ret = unsafe { libc::syscall(libc::SYS_ioctl, 0, request, &byte as *const u8) };
                if !fails_with(ret, libc::EPERM) {
                    return 1;
                }
            }
            // Ordinary ioctls still pass the filter (the fd may not be a tty).
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            let mut size: libc::winsize = unsafe { std::mem::zeroed() };
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            let ret = unsafe { libc::ioctl(0, libc::TIOCGWINSZ, &mut size) };
            if ret != 0 && errno() == libc::EPERM {
                return 2;
            }
            0
        },
    );
}

#[test]
fn container_policy_denies_known_dangers_and_answers_enosys_for_the_unknown() {
    probe(
        "container_policy_denies_known_dangers_and_answers_enosys_for_the_unknown",
        container,
        || {
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            let mount = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    c"/tmp".as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            if !fails_with(mount.into(), libc::EPERM) {
                return 1;
            }
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::syscall(libc::SYS_bpf, 0, 0, 0) },
                libc::EPERM,
            ) {
                return 2;
            }
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) },
                libc::EPERM,
            ) {
                return 3;
            }
            // Not allowlisted and not known-dangerous: ENOSYS, as if the kernel
            // lacked it, so libc and runtimes fall back.
            for unknown in [libc::SYS_openat2, libc::SYS_futex_waitv] {
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                if !fails_with(unsafe { libc::syscall(unknown, 0, 0, 0, 0) }, libc::ENOSYS) {
                    return 4;
                }
            }
            #[cfg(target_arch = "x86_64")]
            {
                const X32: i64 = 0x4000_0000;
                if !fails_with(
                    // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                    unsafe { libc::syscall(X32 | libc::SYS_getpid) },
                    libc::EPERM,
                ) {
                    return 5;
                }
            }
            0
        },
    );
}

#[test]
fn container_policy_allows_what_ordinary_workloads_use() {
    probe(
        "container_policy_allows_what_ordinary_workloads_use",
        container,
        // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
        || unsafe {
            if libc::getpid() <= 0 {
                return 1;
            }
            let mut info: libc::sysinfo = std::mem::zeroed();
            if libc::sysinfo(&mut info) != 0 {
                return 2;
            }
            let efd = libc::eventfd(0, libc::EFD_CLOEXEC);
            if efd < 0 {
                return 3;
            }
            libc::close(efd);
            let tfd = libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC);
            if tfd < 0 {
                return 4;
            }
            libc::close(tfd);
            let ifd = libc::inotify_init1(libc::IN_CLOEXEC);
            if ifd < 0 {
                return 5;
            }
            libc::close(ifd);
            libc::umask(0o022);
            if libc::getpgrp() <= 0
                || libc::getpriority(libc::PRIO_PROCESS, 0) == -1 && errno() == libc::EPERM
            {
                return 6;
            }
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0
                || libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0
            {
                return 7;
            }
            if libc::prctl(libc::PR_SET_NAME, c"probe".as_ptr()) != 0 {
                return 8;
            }
            let path = std::env::temp_dir().join(format!("seccomp-probe-{}", libc::getpid()));
            if std::fs::write(&path, b"ok").is_err()
                || std::fs::read(&path).ok().as_deref() != Some(b"ok")
            {
                return 9;
            }
            let _ = std::fs::remove_file(&path);
            if !threads_and_processes_work() {
                return 10;
            }
            0
        },
    );
}

#[test]
fn vmm_policy_blocks_namespaces_mounts_and_exec_but_keeps_threads_and_files() {
    probe(
        "vmm_policy_blocks_namespaces_mounts_and_exec_but_keeps_threads_and_files",
        vmm,
        || {
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::unshare(libc::CLONE_NEWUSER) }.into(),
                libc::EPERM,
            ) {
                return 1;
            }
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            let mount = unsafe {
                libc::mount(
                    c"none".as_ptr(),
                    c"/tmp".as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    std::ptr::null(),
                )
            };
            if !fails_with(mount.into(), libc::EPERM) {
                return 2;
            }
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) },
                libc::ENOSYS,
            ) {
                return 3;
            }
            if !fails_with(raw_clone(libc::CLONE_NEWNET), libc::EPERM) {
                return 4;
            }
            let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            if !fails_with(
                // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                unsafe { libc::execve(argv[0], argv.as_ptr(), envp.as_ptr()) }.into(),
                libc::EPERM,
            ) {
                return 5;
            }
            // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
            if !fails_with(unsafe { libc::setuid(0) }.into(), libc::EPERM) {
                return 6;
            }
            #[cfg(target_arch = "x86_64")]
            {
                const X32: i64 = 0x4000_0000;
                if !fails_with(
                    // SAFETY: a probe: integer, null or live-local arguments, in a process that exists only to make it.
                    unsafe { libc::syscall(X32 | libc::SYS_mount, 0, 0, 0, 0, 0) },
                    libc::EPERM,
                ) {
                    return 7;
                }
            }
            if std::thread::spawn(|| 7).join().ok() != Some(7) {
                return 8;
            }
            let path = std::env::temp_dir().join(format!("vmm-seccomp-{}", std::process::id()));
            if std::fs::write(&path, b"ok").is_err()
                || std::fs::read(&path).ok().as_deref() != Some(b"ok")
            {
                return 9;
            }
            let _ = std::fs::remove_file(&path);
            0
        },
    );
}
