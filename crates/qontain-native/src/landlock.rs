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
use anyhow::{Result, anyhow};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const CREATE_RULESET_VERSION: u32 = 1 << 0;
/// Oldest Landlock ABI used (Linux 5.19+). ABI 1 cannot grant REFER, so
/// every rename or link across directories would fail with EXDEV: guest
/// package installs would break.
const MIN_ABI: u32 = 2;
/// The ABI that added ACCESS_FS_TRUNCATE (Linux 6.2).
const TRUNCATE_ABI: u32 = 3;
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
const ACCESS_FS_REFER: u64 = 1 << 13;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;
/// Paths the VMM must be able to write besides the guest root.
const VMM_DEVICES: [&str; 2] = ["/dev/kvm", "/dev/null"];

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
    // SAFETY: with LANDLOCK_CREATE_RULESET_VERSION the call reads no
    // attribute and only returns the version.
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

/// The rights a file beneath an allowed path gets.
fn file_rights(abi: u32) -> u64 {
    ACCESS_FS_WRITE_FILE
        | if abi >= TRUNCATE_ABI {
            ACCESS_FS_TRUNCATE
        } else {
            0
        }
}

/// Every write-type right the ABI knows: all are denied unless allowed.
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
        | if abi >= MIN_ABI { ACCESS_FS_REFER } else { 0 }
}

/// The ABI to confine with, of the kernel's `abi`: None below MIN_ABI.
fn usable(abi: Option<u32>) -> Option<u32> {
    abi.filter(|abi| *abi >= MIN_ABI)
}

/// Write access limited to some directories and files, prepared before
/// fork and applied after it.
pub(crate) struct WritePolicy {
    abi: u32,
    paths: Vec<(CString, bool)>,
}

impl WritePolicy {
    /// The policy allowing writes beneath `writable` (those that exist), or
    /// None when the kernel has no usable Landlock.
    pub fn new(writable: &[PathBuf]) -> Result<Option<Self>> {
        Self::with_abi(abi_version(), writable)
    }

    fn with_abi(abi: Option<u32>, writable: &[PathBuf]) -> Result<Option<Self>> {
        let Some(abi) = usable(abi) else {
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
    /// directory. None when the kernel has no usable Landlock.
    pub fn for_view(writable: &[(PathBuf, bool)]) -> Result<Option<Self>> {
        Self::for_view_with_abi(abi_version(), writable)
    }

    fn for_view_with_abi(abi: Option<u32>, writable: &[(PathBuf, bool)]) -> Result<Option<Self>> {
        let Some(abi) = usable(abi) else {
            return Ok(None);
        };
        Self::for_paths(abi, writable).map(Some)
    }

    fn for_paths(abi: u32, writable: &[(PathBuf, bool)]) -> Result<Self> {
        let paths = writable
            .iter()
            .map(|(p, is_dir)| {
                let path = CString::new(p.as_os_str().as_bytes())
                    .map_err(|_| anyhow!("writable path contains a NUL byte: {}", p.display()))?;
                Ok((path, *is_dir))
            })
            .collect::<Result<_>>()?;
        Ok(Self { abi, paths })
    }

    /// The rights a rule for an allowed path grants.
    fn allowed_rights(&self, is_dir: bool) -> u64 {
        if is_dir {
            handled_rights(self.abi)
        } else {
            file_rights(self.abi)
        }
    }

    /// Restrict the calling process and its future children.
    /// Async-signal-safe.
    pub fn apply_after_fork(&self) -> Result<(), Fail> {
        let attr = RulesetAttr {
            handled_access_fs: handled_rights(self.abi),
        };
        // SAFETY: `attr` is a valid ruleset attribute of the size passed.
        let ruleset = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        } as libc::c_int;
        child::check(ruleset, Stage::Landlock)?;
        let result = self
            .add_rules(ruleset)
            .and_then(|()| restrict_self(ruleset));
        // SAFETY: closes the ruleset this function opened.
        unsafe { libc::close(ruleset) };
        result
    }

    fn add_rules(&self, ruleset: libc::c_int) -> Result<(), Fail> {
        for (path, is_dir) in &self.paths {
            // SAFETY: `path` is a NUL-terminated string `self` owns.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            // A path the VMM cannot reach (hidden by the sandbox's mounts
            // or not searchable by its uid) it cannot write either:
            // leaving out its rule only narrows the policy.
            if fd < 0 && matches!(child::errno(), libc::ENOENT | libc::EACCES) {
                continue;
            }
            let fd = child::check(fd, Stage::Landlock)?;
            let rule = PathBeneathAttr {
                allowed_access: self.allowed_rights(*is_dir),
                parent_fd: fd,
            };
            // SAFETY: `rule` is a valid path-beneath attribute and `fd` is
            // open.
            let added = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset,
                    RULE_PATH_BENEATH,
                    &rule as *const PathBeneathAttr,
                    0u32,
                )
            };
            let failure = Fail::last(Stage::Landlock);
            // SAFETY: closes the descriptor opened above.
            unsafe { libc::close(fd) };
            if added != 0 {
                return Err(failure);
            }
        }
        Ok(())
    }
}

/// no_new_privs, which an unprivileged process needs to restrict itself,
/// then the ruleset.
fn restrict_self(ruleset: libc::c_int) -> Result<(), Fail> {
    // SAFETY: both calls take integers only.
    let restricted = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0u32) == 0
    };
    if restricted {
        Ok(())
    } else {
        Err(Fail::last(Stage::Landlock))
    }
}

/// Paths the VMM must be able to write besides the guest root.
pub(crate) fn vmm_device_paths() -> [&'static Path; 2] {
    VMM_DEVICES.map(Path::new)
}

#[cfg(test)]
mod tests;
