use super::*;
use rstest::rstest;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
/// AUDIT_ARCH_I386: a 32-bit process on an x86_64 kernel.
const FOREIGN_ARCH: u32 = 0x4000_0003;

/// What the kernel decides for one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Allow,
    Errno(i32),
    Kill,
}

/// `struct seccomp_data` as the filters read it, by 32-bit word.
struct Call {
    nr: i64,
    arch: u32,
    args: [u64; 6],
}

impl Call {
    fn new(nr: i64, args: &[u64]) -> Self {
        let mut all = [0; 6];
        all[..args.len()].copy_from_slice(args);
        Self {
            nr,
            arch: AUDIT_ARCH,
            args: all,
        }
    }

    /// The word at `offset` (nr, arch, instruction pointer, then the
    /// arguments, low word first on these little-endian targets).
    fn word(&self, offset: u32) -> u32 {
        match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 | 12 => 0,
            _ => {
                let index = (offset as usize - 16) / 8;
                let arg = self.args[index];
                if offset.is_multiple_of(8) {
                    arg as u32
                } else {
                    (arg >> 32) as u32
                }
            }
        }
    }
}

/// Run one classic BPF program as the kernel does for a syscall.
fn run(program: &[seccompiler::sock_filter], call: &Call) -> u32 {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JA: u16 = 0x05;
    const BPF_JEQ_K: u16 = 0x15;
    const BPF_JGT_K: u16 = 0x25;
    const BPF_JGE_K: u16 = 0x35;
    const BPF_JSET_K: u16 = 0x45;
    const BPF_AND_K: u16 = 0x54;
    const BPF_RET_K: u16 = 0x06;
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let insn = &program[pc];
        pc += 1;
        let jump = |taken: bool| usize::from(if taken { insn.jt } else { insn.jf });
        match insn.code {
            BPF_LD_W_ABS => acc = call.word(insn.k),
            BPF_AND_K => acc &= insn.k,
            BPF_JA => pc += insn.k as usize,
            BPF_JEQ_K => pc += jump(acc == insn.k),
            BPF_JGT_K => pc += jump(acc > insn.k),
            BPF_JGE_K => pc += jump(acc >= insn.k),
            BPF_JSET_K => pc += jump(acc & insn.k != 0),
            BPF_RET_K => return insn.k,
            code => panic!("BPF instruction {code:#x} not modelled"),
        }
    }
}

/// The kernel's verdict over a stack of programs: every program runs, the
/// most restrictive action wins, and between equal actions the most
/// recently installed program does.
fn verdict(policy: &Policy, call: &Call) -> Verdict {
    let mut result = SECCOMP_RET_ALLOW;
    for program in policy.programs.iter().rev() {
        let ret = run(program, call);
        if ((ret & SECCOMP_RET_ACTION_FULL) as i32) < ((result & SECCOMP_RET_ACTION_FULL) as i32) {
            result = ret;
        }
    }
    match result & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_ALLOW => Verdict::Allow,
        SECCOMP_RET_ERRNO => Verdict::Errno((result & SECCOMP_RET_DATA) as i32),
        SECCOMP_RET_KILL_PROCESS => Verdict::Kill,
        other => panic!("unexpected action {other:#x}"),
    }
}

const EPERM: Verdict = Verdict::Errno(libc::EPERM);
const ENOSYS: Verdict = Verdict::Errno(libc::ENOSYS);
const HIGH_BITS: u64 = 1 << 32;

fn container() -> Policy {
    Policy::container().unwrap()
}

fn vmm() -> Policy {
    Policy::vmm().unwrap()
}

fn flag(value: libc::c_int) -> u64 {
    value as u64
}

#[rstest]
#[case::ordinary_call(libc::SYS_getpid, &[], Verdict::Allow)]
#[case::file_io(libc::SYS_openat, &[0, 0, 0], Verdict::Allow)]
#[case::a_mount(libc::SYS_mount, &[], EPERM)]
#[case::bpf(libc::SYS_bpf, &[], EPERM)]
#[case::ptrace(libc::SYS_ptrace, &[], EPERM)]
#[case::unshare(libc::SYS_unshare, &[flag(libc::CLONE_NEWUSER)], EPERM)]
#[case::an_unknown_call_looks_missing(libc::SYS_openat2, &[], ENOSYS)]
#[case::clone3_looks_missing_so_libc_falls_back(libc::SYS_clone3, &[], ENOSYS)]
#[case::a_thread(
    libc::SYS_clone,
    &[flag(libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES | libc::CLONE_SIGHAND | libc::CLONE_THREAD)],
    Verdict::Allow
)]
#[case::a_new_user_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWUSER | libc::SIGCHLD)], EPERM)]
#[case::a_new_network_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWNET)], EPERM)]
#[case::a_new_mount_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWNS)], EPERM)]
#[case::a_new_pid_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWPID)], EPERM)]
#[case::a_new_cgroup_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWCGROUP)], EPERM)]
#[case::a_new_uts_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWUTS)], EPERM)]
#[case::a_new_ipc_namespace(libc::SYS_clone, &[flag(libc::CLONE_NEWIPC)], EPERM)]
#[case::an_inet_socket(libc::SYS_socket, &[flag(libc::AF_INET), flag(libc::SOCK_STREAM)], Verdict::Allow)]
#[case::an_inet6_socket(libc::SYS_socket, &[flag(libc::AF_INET6), flag(libc::SOCK_DGRAM)], Verdict::Allow)]
#[case::a_unix_socket(libc::SYS_socket, &[flag(libc::AF_UNIX)], Verdict::Allow)]
#[case::netlink_route(
    libc::SYS_socket,
    &[flag(libc::AF_NETLINK), flag(libc::SOCK_RAW), flag(libc::NETLINK_ROUTE)],
    Verdict::Allow
)]
#[case::netlink_audit(
    libc::SYS_socket,
    &[flag(libc::AF_NETLINK), flag(libc::SOCK_RAW), flag(libc::NETLINK_AUDIT)],
    EPERM
)]
#[case::netlink_route_with_high_bits_stays_route(
    libc::SYS_socket,
    &[flag(libc::AF_NETLINK), flag(libc::SOCK_RAW), HIGH_BITS | flag(libc::NETLINK_ROUTE)],
    Verdict::Allow
)]
#[case::a_packet_socket(libc::SYS_socket, &[flag(libc::AF_PACKET)], EPERM)]
#[case::a_vsock_socket(libc::SYS_socket, &[flag(libc::AF_VSOCK)], EPERM)]
#[case::an_alg_socket(libc::SYS_socket, &[flag(libc::AF_ALG)], EPERM)]
#[case::a_family_hidden_by_high_bits(libc::SYS_socket, &[HIGH_BITS | flag(libc::AF_PACKET)], EPERM)]
#[case::an_inet_family_with_high_bits(libc::SYS_socket, &[HIGH_BITS | flag(libc::AF_INET)], Verdict::Allow)]
#[case::a_unix_socket_pair(libc::SYS_socketpair, &[flag(libc::AF_UNIX)], Verdict::Allow)]
#[case::an_inet_socket_pair(libc::SYS_socketpair, &[flag(libc::AF_INET)], EPERM)]
#[case::terminal_injection(libc::SYS_ioctl, &[0, libc::TIOCSTI], EPERM)]
#[case::terminal_injection_with_high_bits(libc::SYS_ioctl, &[0, HIGH_BITS | libc::TIOCSTI], EPERM)]
#[case::linux_console_ioctl(libc::SYS_ioctl, &[0, libc::TIOCLINUX], EPERM)]
#[case::an_ordinary_ioctl(libc::SYS_ioctl, &[0, libc::TIOCGWINSZ], Verdict::Allow)]
fn the_container_policy_decides(#[case] nr: i64, #[case] args: &[u64], #[case] expected: Verdict) {
    assert_eq!(verdict(&container(), &Call::new(nr, args)), expected);
}

#[rstest]
#[case::file_io(libc::SYS_openat, Verdict::Allow)]
#[case::a_call_the_container_lacks(libc::SYS_openat2, Verdict::Allow)]
#[case::exec(libc::SYS_execve, EPERM)]
#[case::exec_at(libc::SYS_execveat, EPERM)]
#[case::setuid(libc::SYS_setuid, EPERM)]
#[case::setgroups(libc::SYS_setgroups, EPERM)]
#[case::capset(libc::SYS_capset, EPERM)]
#[case::a_mount(libc::SYS_mount, EPERM)]
#[case::clone3_looks_missing_so_libc_falls_back(libc::SYS_clone3, ENOSYS)]
fn the_vmm_policy_decides(#[case] nr: i64, #[case] expected: Verdict) {
    assert_eq!(verdict(&vmm(), &Call::new(nr, &[])), expected);
}

#[rstest]
#[case::thread(flag(libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND), Verdict::Allow)]
#[case::user(flag(libc::CLONE_NEWUSER), EPERM)]
#[case::net(flag(libc::CLONE_NEWNET), EPERM)]
#[case::mount(flag(libc::CLONE_NEWNS | libc::CLONE_VM), EPERM)]
#[case::pid(flag(libc::CLONE_NEWPID), EPERM)]
#[case::cgroup(flag(libc::CLONE_NEWCGROUP), EPERM)]
#[case::uts(flag(libc::CLONE_NEWUTS), EPERM)]
#[case::ipc(flag(libc::CLONE_NEWIPC), EPERM)]
fn the_vmm_may_spawn_threads_but_no_namespaces(#[case] flags: u64, #[case] expected: Verdict) {
    assert_eq!(
        verdict(&vmm(), &Call::new(libc::SYS_clone, &[flags])),
        expected
    );
}

#[rstest]
fn every_always_denied_call_is_refused_by_both_policies(
    #[values(container(), vmm())] policy: Policy,
) {
    for &nr in ALWAYS_DENIED {
        assert_eq!(verdict(&policy, &Call::new(nr, &[])), EPERM, "syscall {nr}");
    }
}

#[test]
fn every_allowlisted_call_with_harmless_arguments_is_allowed() {
    let policy = container();
    for &nr in CONTAINER_ALLOWED.iter().chain(CONTAINER_ALLOWED_ARCH) {
        // AF_UNIX for socket and socketpair, a thread for clone.
        let args = [flag(libc::AF_UNIX), 0];
        assert_eq!(
            verdict(&policy, &Call::new(nr, &args)),
            Verdict::Allow,
            "syscall {nr}"
        );
    }
}

#[test]
fn the_vmm_never_changes_identity_or_executes() {
    let policy = vmm();
    for &nr in VMM_ONLY_DENIED {
        assert_eq!(verdict(&policy, &Call::new(nr, &[])), EPERM, "syscall {nr}");
    }
}

#[rstest]
fn another_architecture_is_killed(#[values(container(), vmm())] policy: Policy) {
    let call = Call {
        arch: FOREIGN_ARCH,
        ..Call::new(libc::SYS_getpid, &[])
    };
    assert_eq!(verdict(&policy, &call), Verdict::Kill);
}

#[cfg(target_arch = "x86_64")]
#[rstest]
fn x32_calls_are_refused_whatever_their_number(
    #[values(container(), vmm())] policy: Policy,
    #[values(libc::SYS_getpid, libc::SYS_openat, libc::SYS_mount, 0x3fff_ffff)] nr: i64,
) {
    let call = Call::new(X32_SYSCALL_BIT as i64 | nr, &[]);
    assert_eq!(verdict(&policy, &call), EPERM);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn the_x32_guard_leaves_native_and_foreign_calls_to_the_other_programs() {
    let guard = x32_guard().unwrap();
    let native = Call::new(X32_SYSCALL_BIT as i64 - 1, &[]);
    assert_eq!(run(&guard, &native), SECCOMP_RET_ALLOW);
    let foreign = Call {
        arch: FOREIGN_ARCH,
        ..Call::new(X32_SYSCALL_BIT as i64, &[])
    };
    assert_eq!(run(&guard, &foreign), SECCOMP_RET_ALLOW);
}

#[test]
fn nothing_is_both_allowed_and_unconditionally_denied() {
    let allowed: std::collections::HashSet<i64> = CONTAINER_ALLOWED
        .iter()
        .chain(CONTAINER_ALLOWED_ARCH)
        .copied()
        .collect();
    assert_eq!(
        allowed.len(),
        CONTAINER_ALLOWED.len() + CONTAINER_ALLOWED_ARCH.len(),
        "a syscall is listed twice"
    );
    for nr in ALWAYS_DENIED {
        assert!(!allowed.contains(nr), "syscall {nr} is allowed and denied");
    }
    assert!(
        !allowed.contains(&libc::SYS_clone3),
        "clone3 must stay ENOSYS"
    );
}

#[test]
fn every_program_fits_the_kernel_limit() {
    for policy in [container(), vmm()] {
        let expected = if cfg!(target_arch = "x86_64") { 3 } else { 2 };
        assert_eq!(policy.programs.len(), expected);
        assert!(policy.programs.iter().all(|p| p.len() <= MAX_PROGRAM_LEN));
    }
}

#[test]
fn a_program_longer_than_the_kernel_accepts_is_refused_before_it_is_installed() {
    let insn = seccompiler::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    assert!(within_kernel_limit(vec![insn.clone(); MAX_PROGRAM_LEN]).is_ok());
    let error = within_kernel_limit(vec![insn; MAX_PROGRAM_LEN + 1])
        .unwrap_err()
        .to_string();
    assert!(error.contains("4097 instructions"), "{error}");
}

#[rstest]
#[case::container(container(), libc::SYS_mount, libc::EPERM)]
#[case::container_unknown_call(container(), libc::SYS_openat2, libc::ENOSYS)]
#[case::vmm(vmm(), libc::SYS_execve, libc::EPERM)]
fn a_policy_installed_after_fork_holds_in_that_process(
    #[case] policy: Policy,
    #[case] nr: i64,
    #[case] errno: i32,
) {
    let code = crate::test_support::in_child(|| {
        if policy.apply_after_fork().is_err() {
            return 1;
        }
        // SAFETY: a probe with null arguments, in a process that exists
        // only to make it.
        let (refused, allowed) = unsafe {
            (
                libc::syscall(nr, 0, 0, 0, 0, 0) == -1 && crate::child::errno() == errno,
                libc::getpid() > 0,
            )
        };
        if refused && allowed { 0 } else { 2 }
    });
    assert_eq!(code, 0, "the installed policy did not decide as compiled");
}

#[rstest]
#[case::the_agents(apply_container_seccomp_filter as fn() -> Result<()>, libc::SYS_mount)]
#[case::the_vmms(apply_vmm_seccomp_filter as fn() -> Result<()>, libc::SYS_execve)]
#[case::a_compiled_policy(|| container().apply(), libc::SYS_bpf)]
fn a_policy_applied_to_a_process_refuses_its_calls(
    #[case] apply: fn() -> Result<()>,
    #[case] nr: i64,
) {
    let code = crate::test_support::in_child(|| {
        if apply().is_err() {
            return 1;
        }
        // SAFETY: a probe with null arguments, in a process that exists
        // only to make it.
        let refused = unsafe { libc::syscall(nr, 0, 0, 0, 0, 0) } == -1
            && crate::child::errno() == libc::EPERM;
        if refused { 0 } else { 2 }
    });
    assert_eq!(code, 0, "the applied policy let syscall {nr} through");
}
