//! The program a sandbox process finally executes, prepared before fork.

use crate::child::{self, Fail, Stage};
use anyhow::{Result, anyhow};
use std::ffi::{CString, c_char};

/// close_range(2)'s flag to mark the range close-on-exec instead of
/// closing it.
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
/// The first descriptor the workload must not inherit: everything above
/// stderr.
const FIRST_INHERITED_FD: libc::c_uint = 3;

/// Convert argv or envp entries, refusing any with an interior NUL rather
/// than silently dropping it.
pub(crate) fn cstrings(items: &[String], what: &str) -> Result<Vec<CString>> {
    items
        .iter()
        .map(|item| {
            CString::new(item.as_str()).map_err(|_| anyhow!("{what} contains a NUL byte: {item:?}"))
        })
        .collect()
}

/// A program, argv and envp ready for execve without allocating.
pub(crate) struct ExecPlan {
    path: CString,
    // The pointer arrays point into these.
    _argv: Vec<CString>,
    _envp: Vec<CString>,
    argv_ptrs: Vec<*const c_char>,
    envp_ptrs: Vec<*const c_char>,
}

impl ExecPlan {
    /// argv[0] is `program`, followed by `args`.
    pub fn new(program: &str, args: &[String], env: &[String]) -> Result<Self> {
        let path = CString::new(program)
            .map_err(|_| anyhow!("program path contains a NUL byte: {program:?}"))?;
        let mut argv = vec![path.clone()];
        argv.extend(cstrings(args, "argument")?);
        let envp = cstrings(env, "environment entry")?;
        let terminated = |items: &[CString]| {
            items
                .iter()
                .map(|s| s.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect()
        };
        Ok(Self {
            argv_ptrs: terminated(&argv),
            envp_ptrs: terminated(&envp),
            path,
            _argv: argv,
            _envp: envp,
        })
    }

    /// Mark every inherited descriptor above stderr close-on-exec (the
    /// parent's sockets and pipes must not reach the workload), then exec.
    /// Only returns on failure.
    pub fn exec(&self) -> Fail {
        // SAFETY: close_range takes integers. The path and the
        // NULL-terminated pointer arrays point into strings `self` owns,
        // which outlive the call.
        unsafe {
            // Linux 5.11+; on older kernels the parent's fds are already
            // O_CLOEXEC (Rust and tokio open everything that way).
            libc::syscall(
                libc::SYS_close_range,
                FIRST_INHERITED_FD,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            );
            libc::execve(
                self.path.as_ptr(),
                self.argv_ptrs.as_ptr(),
                self.envp_ptrs.as_ptr(),
            );
        }
        Fail(Stage::Exec, child::errno())
    }
}

#[cfg(test)]
mod tests;
