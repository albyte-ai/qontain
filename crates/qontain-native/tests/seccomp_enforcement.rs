//! Dynamic validation: the seccomp filter must actually ENFORCE at runtime,
//! not merely compile. Round 10 fixed a bug where the filter never built;
//! this proves that once applied, a denied syscall really is blocked (EPERM)
//! while an allowed one succeeds.
//!
//! The filter is applied in a forked CHILD so it can never kill the test
//! runner. The child encodes its result in its exit code:
//!   11 = denied syscall (sysinfo) blocked with EPERM AND allowed one worked
//!   12 = allowed syscall (getpid) failed unexpectedly
//!   13 = denied syscall was NOT blocked (filter not enforcing) — the bug
//!   14 = applying the filter failed
//!
//! Seccomp application needs neither root nor cgroups (seccompiler sets
//! NO_NEW_PRIVS itself), so this runs anywhere Linux does.

#![cfg(target_os = "linux")]

use std::process::exit;

fn child_body() -> ! {
    // Apply the real container filter.
    if qontain_native::seccomp::apply_container_seccomp_filter().is_err() {
        exit(14);
    }

    // Allowed: getpid() must still work.
    // SAFETY: getpid is always safe.
    let pid = unsafe { libc::getpid() };
    if pid <= 0 {
        exit(12);
    }

    // Denied: sysinfo() is NOT in the allowlist, so the filter (configured
    // with SeccompAction::Errno(EPERM)) must make it fail with EPERM rather
    // than succeed.
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer; the call is either allowed (fills info) or
    // blocked (returns -1 with errno set).
    let rc = unsafe { libc::sysinfo(&mut info as *mut libc::sysinfo) };
    if rc == 0 {
        // The syscall went through -> filter is NOT enforcing. This is the
        // exact failure round 10 would have caused (filter never applied).
        exit(13);
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if err == libc::EPERM {
        exit(11);
    }
    // Blocked but with a different errno — treat as not-the-expected-policy.
    exit(13);
}

#[test]
fn filter_blocks_denied_syscall_and_allows_permitted() {
    // SAFETY: fork in a test; the child only makes the syscalls above and
    // never returns to harness code.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        child_body();
    }

    let mut status: libc::c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status as *mut libc::c_int, 0) };
    assert_eq!(waited, pid, "waitpid failed");

    assert!(
        libc::WIFEXITED(status),
        "child did not exit normally (status {status:#x}) — filter may have \
         killed it instead of returning EPERM"
    );
    let code = libc::WEXITSTATUS(status);

    match code {
        11 => { /* denied syscall blocked with EPERM, allowed one worked */ }
        13 => panic!("SECCOMP NOT ENFORCING: denied syscall (sysinfo) was allowed"),
        12 => panic!("allowed syscall (getpid) failed under the filter"),
        14 => panic!("failed to apply the seccomp filter"),
        other => panic!("unexpected child exit code {other}"),
    }
}
