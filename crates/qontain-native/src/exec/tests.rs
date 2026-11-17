use super::*;
use crate::test_support::in_child;
use rstest::rstest;
use std::ffi::CStr;

/// A descriptor number the test leaves open, without close-on-exec, across
/// exec.
const LEAKED_FD: libc::c_int = 100;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// Fork, run `before` and then `plan`, and return the child's exit status:
/// the program's, or the errno exec failed with.
fn run(plan: &ExecPlan, before: impl FnOnce()) -> i32 {
    // SAFETY: the child makes only async-signal-safe calls and exits.
    match unsafe { libc::fork() } {
        0 => {
            before();
            let Fail(_, errno) = plan.exec();
            child::exit_now(errno)
        }
        pid if pid > 0 => {
            let mut status = 0;
            // SAFETY: waits for the child just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            child::exit_code(status)
        }
        _ => panic!("fork failed"),
    }
}

#[rstest]
#[case::in_the_program("/bin/\0true", &[], &[])]
#[case::in_an_argument("/bin/true", &["a\0"], &[])]
#[case::in_an_environment_entry("/bin/true", &[], &["A=1", "B=\0x"])]
fn a_nul_byte_is_an_error_not_a_shorter_string(
    #[case] program: &str,
    #[case] args: &[&str],
    #[case] env: &[&str],
) {
    let error = ExecPlan::new(program, &strings(args), &strings(env))
        .err()
        .expect("accepted a NUL byte")
        .to_string();
    assert!(error.contains("NUL byte"), "{error}");
}

#[test]
fn argv_starts_with_the_program_and_both_lists_are_null_terminated() {
    let plan = ExecPlan::new("/bin/true", &strings(&["x"]), &strings(&["A=1"])).unwrap();
    let argv: Vec<&str> = plan.argv_ptrs[..2]
        .iter()
        // SAFETY: the pointers point into the plan's own C strings.
        .map(|p| unsafe { CStr::from_ptr(*p) }.to_str().unwrap())
        .collect();
    assert_eq!(argv, ["/bin/true", "x"]);
    assert!(plan.argv_ptrs[2].is_null());
    assert_eq!(plan.envp_ptrs.len(), 2);
    assert!(plan.envp_ptrs[1].is_null());
}

#[test]
fn the_program_runs_with_its_arguments_and_environment() {
    let plan = ExecPlan::new(
        "/bin/sh",
        &strings(&[
            "-c",
            "[ \"$0\" = /bin/sh ] && [ \"$GREETING\" = hi ] && exit 7",
        ]),
        &strings(&["GREETING=hi"]),
    )
    .unwrap();
    assert_eq!(run(&plan, || {}), 7);
}

#[test]
fn a_program_that_cannot_run_reports_the_exec_errno() {
    let plan = ExecPlan::new("/nonexistent/program", &[], &[]).unwrap();
    assert_eq!(run(&plan, || {}), libc::ENOENT);
}

/// Whether close_range can mark descriptors close-on-exec (Linux 5.11+).
fn kernel_marks_ranges_close_on_exec() -> bool {
    // SAFETY: an empty range: nothing is marked.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            libc::c_uint::MAX,
            libc::c_uint::MAX,
            CLOSE_RANGE_CLOEXEC,
        ) == 0
    }
}

#[test]
fn inherited_descriptors_do_not_reach_the_program() {
    if !kernel_marks_ranges_close_on_exec() {
        eprintln!("SKIP: close_range cannot mark descriptors close-on-exec before Linux 5.11");
        return;
    }
    let check = format!("[ ! -e /proc/self/fd/{LEAKED_FD} ]");
    let plan = ExecPlan::new("/bin/sh", &strings(&["-c", &check]), &[]).unwrap();
    let code = run(&plan, || {
        // SAFETY: dup2 without O_CLOEXEC, as an inherited socket would be.
        unsafe { libc::dup2(2, LEAKED_FD) };
    });
    assert_eq!(code, 0, "descriptor {LEAKED_FD} reached the program");
}

#[test]
fn a_failed_exec_leaves_the_descriptors_open_for_its_report() {
    let plan = ExecPlan::new("/nonexistent/program", &[], &[]).unwrap();
    let code = in_child(|| {
        // SAFETY: dup2 without O_CLOEXEC, as a report pipe's end would be.
        unsafe { libc::dup2(2, LEAKED_FD) };
        plan.exec();
        // SAFETY: F_GETFD only reads the descriptor's flags.
        i32::from(unsafe { libc::fcntl(LEAKED_FD, libc::F_GETFD) } < 0)
    });
    assert_eq!(code, 0, "descriptor {LEAKED_FD} was closed");
}

#[test]
fn entries_convert_in_order() {
    let converted = cstrings(&strings(&["a", "b"]), "argument").unwrap();
    assert_eq!(converted, [c"a".to_owned(), c"b".to_owned()]);
}
