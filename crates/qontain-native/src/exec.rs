//! The program a sandbox process finally executes, prepared before fork.

use crate::child::{self, Fail, Stage};
use anyhow::{Result, anyhow};
use std::ffi::{CString, c_char};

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
        const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
        unsafe {
            // Linux 5.11+; on older kernels the parent's fds are already
            // O_CLOEXEC (Rust and tokio open everything that way).
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC);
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
mod tests {
    use super::*;

    #[test]
    fn nul_bytes_are_errors_not_dropped_entries() {
        assert!(ExecPlan::new("/bin/true", &[], &["A=1".into(), "B=\0x".into()]).is_err());
        assert!(ExecPlan::new("/bin/true", &["a\0".into()], &[]).is_err());
        assert!(ExecPlan::new("/bin/\0true", &[], &[]).is_err());
        let plan = ExecPlan::new("/bin/true", &["x".into()], &["A=1".into()]).unwrap();
        assert_eq!(plan.argv_ptrs.len(), 3);
        assert!(plan.argv_ptrs[2].is_null() && plan.envp_ptrs[1].is_null());
    }
}
