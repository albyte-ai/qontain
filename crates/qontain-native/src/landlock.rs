//! Landlock write confinement for the VMM.
//!
//! The VMM cannot be pivoted into a minimal root: it is the qontain binary
//! re-executed with libkrun and libkrunfw, and its virtio-fs passthrough
//! serves the guest's whole root. Instead it keeps the sandbox's private
//! copy of the host mount tree, runs as the sandbox's unmapped workload
//! uid (so it owns no host files), and Landlock restricts every write-type
//! access to the guest root (overlay or read-only), its volumes, /dev/kvm and
//! /dev/null. Reads stay unrestricted because the VMM loads its libraries
//! from the host. Kernels without Landlock (before 5.13, or with it
//! disabled, or ABI 1 before 5.19, which cannot allow cross-directory renames)
//! run the VMM without this layer; the parent logs that.

use crate::child::{self, Fail, Stage};
use anyhow::Result;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const CREATE_RULESET_VERSION: u32 = 1 << 0;
/// Oldest Landlock ABI used (Linux 5.19+).
const MIN_ABI: u32 = 2;
const RULE_PATH_BENEATH: libc::c_int = 1;

const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
/// ABI 2.
const ACCESS_FS_REFER: u64 = 1 << 13;
/// ABI 3.
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// The Landlock ABI version the kernel supports, or None without Landlock.
pub fn abi_version() -> Option<u32> {
    let version = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    (version > 0).then_some(version as u32)
}

fn file_rights(abi: u32) -> u64 {
    ACCESS_FS_WRITE_FILE | if abi >= 3 { ACCESS_FS_TRUNCATE } else { 0 }
}

fn handled_rights(abi: u32) -> u64 {
    file_rights(abi)
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM
        | if abi >= 2 { ACCESS_FS_REFER } else { 0 }
}

/// Write access limited to some directories and files, prepared before
/// fork and applied after it.
pub(crate) struct WritePolicy {
    abi: u32,
    paths: Vec<(CString, bool)>,
}

impl WritePolicy {
    /// None when the kernel has no Landlock.
    pub fn new(writable: &[PathBuf]) -> Result<Option<Self>> {
        // ABI 1 cannot grant REFER, so every rename or link across
        // directories fails with EXDEV: guest package installs would break.
        let Some(abi) = abi_version().filter(|abi| *abi >= MIN_ABI) else {
            return Ok(None);
        };
        let paths: Vec<(PathBuf, bool)> = writable
            .iter()
            .filter(|p| p.exists())
            .map(|p| (p.clone(), p.is_dir()))
            .collect();
        Self::for_paths(abi, &paths).map(Some)
    }

    /// For paths as the payload will see them, which need not exist in the
    /// caller's view (a minimal VMM root): each with whether it is a
    /// directory. None when the kernel has no Landlock.
    pub fn for_view(writable: &[(PathBuf, bool)]) -> Result<Option<Self>> {
        let Some(abi) = abi_version().filter(|abi| *abi >= MIN_ABI) else {
            return Ok(None);
        };
        Self::for_paths(abi, writable).map(Some)
    }

    fn for_paths(abi: u32, writable: &[(PathBuf, bool)]) -> Result<Self> {
        let paths = writable
            .iter()
            .map(|(p, is_dir)| Ok((CString::new(p.as_os_str().as_bytes())?, *is_dir)))
            .collect::<Result<_>>()?;
        Ok(Self { abi, paths })
    }

    /// Restrict the calling process and its future children.
    /// Async-signal-safe.
    pub fn apply_after_fork(&self) -> Result<(), Fail> {
        let fail = |_| Fail::last(Stage::Landlock);
        let attr = RulesetAttr {
            handled_access_fs: handled_rights(self.abi),
        };
        let ruleset = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        } as libc::c_int;
        child::check(ruleset, Stage::Landlock)?;
        let result = (|| {
            for (path, is_dir) in &self.paths {
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                // A path the VMM cannot reach (hidden by the sandbox's mounts
                // or not searchable by its uid) it cannot write either:
                // leaving out its rule only narrows the policy.
                if fd < 0 && matches!(child::errno(), libc::ENOENT | libc::EACCES) {
                    continue;
                }
                let fd = child::check(fd, Stage::Landlock)?;
                let rule = PathBeneathAttr {
                    allowed_access: if *is_dir {
                        handled_rights(self.abi)
                    } else {
                        file_rights(self.abi)
                    },
                    parent_fd: fd,
                };
                let added = unsafe {
                    libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset,
                        RULE_PATH_BENEATH,
                        &rule as *const PathBeneathAttr,
                        0u32,
                    )
                };
                unsafe { libc::close(fd) };
                if added != 0 {
                    return Err(fail(()));
                }
            }
            if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
                || unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) } != 0
            {
                return Err(fail(()));
            }
            Ok(())
        })();
        unsafe { libc::close(ruleset) };
        result
    }
}

/// Paths the VMM must be able to write besides the guest root.
pub(crate) fn vmm_device_paths() -> [&'static Path; 2] {
    [Path::new("/dev/kvm"), Path::new("/dev/null")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_outside_the_allowed_tree_are_denied() {
        let base = std::env::temp_dir().join(format!("qontain-landlock-{}", std::process::id()));
        let (allowed, denied) = (base.join("allowed"), base.join("denied"));
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&denied).unwrap();
        let Some(policy) = WritePolicy::new(std::slice::from_ref(&allowed)).unwrap() else {
            let _ = std::fs::remove_dir_all(&base);
            eprintln!("SKIP: kernel has no Landlock ABI {MIN_ABI}+");
            return;
        };
        let (ok_path, denied_path) = (
            CString::new(allowed.join("f").as_os_str().as_bytes()).unwrap(),
            CString::new(denied.join("f").as_os_str().as_bytes()).unwrap(),
        );
        match unsafe { libc::fork() } {
            0 => {
                let code = (|| {
                    if policy.apply_after_fork().is_err() {
                        return 10;
                    }
                    let create = |p: &CString| unsafe {
                        libc::open(p.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600)
                    };
                    if create(&ok_path) < 0 {
                        return 11;
                    }
                    if create(&denied_path) >= 0 || child::errno() != libc::EACCES {
                        return 12;
                    }
                    0
                })();
                unsafe { libc::_exit(code) }
            }
            pid => {
                let mut status = 0;
                unsafe { libc::waitpid(pid, &mut status, 0) };
                let _ = std::fs::remove_dir_all(&base);
                assert_eq!(child::exit_code(status), 0, "Landlock probe failed");
            }
        }
    }
}
