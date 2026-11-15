//! Each agent's own root filesystem, so no agent ever runs on (or writes
//! into) the shared image cache, where its changes would leak into every
//! later agent started from the same image.
//!
//! - Linux: an overlayfs on the host, lower = the cached image, upper and
//!   work directories in the agent's run directory, nosuid and nodev, so
//!   the image's setuid programs never run with privilege on the host.
//!   Mounting needs privilege; without it the image is copied (reflinked
//!   where the filesystem supports it). The confined vsock VMM is given
//!   this root as its guest's, and sees it nosuid and nodev as well.
//! - macOS: an APFS clone (`cp -c`), which shares blocks until written.
//!
//! Only the vsock microVM backend builds a whole root this way; the native
//! sandbox gives each agent its own overlay itself (qontain-native's
//! managed layer under /run/qontain/layers).
#![cfg_attr(not(krun_any), allow(dead_code))]

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// The agent's root, and the overlay's upper and work directories, in its
/// run directory.
const ROOTFS_DIR: &str = "rootfs";
const UPPER_DIR: &str = "upper";
const WORK_DIR: &str = "work";

/// `cp` flags that copy an image whole: Linux reflinks where it can,
/// macOS clones (APFS), elsewhere a plain recursive copy.
#[cfg(target_os = "linux")]
const COPY_FLAGS: &[&str] = &["-a", "--reflink=auto"];
#[cfg(target_os = "macos")]
const COPY_FLAGS: &[&str] = &["-c", "-R", "-p"];
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const COPY_FLAGS: &[&str] = &["-R", "-p"];

#[cfg(target_os = "linux")]
const MOUNTINFO: &str = "/proc/self/mountinfo";
/// The mount point is field 5 of each mountinfo line.
const MOUNTINFO_MOUNT_POINT: usize = 4;

/// Where an agent's root lives inside its run directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RootLayout {
    pub rootfs: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
}

impl RootLayout {
    pub(crate) fn in_run_dir(run_dir: &Path) -> Self {
        Self {
            rootfs: run_dir.join(ROOTFS_DIR),
            upper: run_dir.join(UPPER_DIR),
            work: run_dir.join(WORK_DIR),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootKind {
    Overlay,
    Copy,
}

/// A prepared per-agent root, unmounted and deleted when dropped.
#[derive(Debug)]
pub(crate) struct AgentRoot {
    layout: RootLayout,
    kind: RootKind,
}

impl AgentRoot {
    /// Give the agent its own root under `run_dir`, backed by `image`.
    /// Blocking: may copy a whole image.
    pub(crate) fn prepare(image: &Path, run_dir: &Path) -> Result<Self> {
        let layout = RootLayout::in_run_dir(run_dir);
        anyhow::ensure!(
            !layout.rootfs.starts_with(image) && !image.starts_with(run_dir),
            "agent root {} overlaps the image cache {}",
            layout.rootfs.display(),
            image.display()
        );
        teardown(&layout);
        std::fs::create_dir_all(&layout.rootfs)
            .with_context(|| format!("cannot create {}", layout.rootfs.display()))?;
        let kind = mount_or_copy(image, &layout)?;
        Ok(Self { layout, kind })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.layout.rootfs
    }

    #[cfg(test)]
    pub(crate) fn kind(&self) -> RootKind {
        self.kind
    }
}

impl Drop for AgentRoot {
    fn drop(&mut self) {
        if self.kind == RootKind::Overlay {
            unmount(&self.layout.rootfs);
        }
        teardown(&self.layout);
    }
}

fn mount_or_copy(image: &Path, layout: &RootLayout) -> Result<RootKind> {
    #[cfg(target_os = "linux")]
    if overlay_mounted(image, layout)? {
        return Ok(RootKind::Overlay);
    }
    copy_tree(image, &layout.rootfs, COPY_FLAGS)?;
    Ok(RootKind::Copy)
}

/// Mount the overlay if this process may; without privilege leave no
/// upper or work directory behind.
#[cfg(target_os = "linux")]
fn overlay_mounted(image: &Path, layout: &RootLayout) -> Result<bool> {
    for dir in [&layout.upper, &layout.work] {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let Err(e) = mount_overlay(image, layout) else {
        return Ok(true);
    };
    tracing::info!(error = %e, "overlay unavailable; copying the image for the agent");
    let _ = std::fs::remove_dir(&layout.upper);
    let _ = std::fs::remove_dir(&layout.work);
    Ok(false)
}

#[cfg(target_os = "linux")]
fn mount_overlay(image: &Path, layout: &RootLayout) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    for dir in [image, &layout.upper, &layout.work] {
        anyhow::ensure!(
            !dir.as_os_str().as_bytes().contains(&b','),
            "overlay paths cannot contain ',': {}",
            dir.display()
        );
    }
    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        image.display(),
        layout.upper.display(),
        layout.work.display()
    );
    let source = CString::new("overlay")?;
    let target = CString::new(layout.rootfs.as_os_str().as_bytes())?;
    let options = CString::new(options)?;
    // SAFETY: every pointer is a NUL-terminated string that outlives the
    // call; mount copies what it needs.
    let ret = unsafe {
        nix::libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            source.as_ptr(),
            nix::libc::MS_NODEV | nix::libc::MS_NOSUID,
            options.as_ptr().cast(),
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).context("mount overlay");
    }
    Ok(())
}

/// Copy the contents of `from` into the existing directory `to`.
fn copy_tree(from: &Path, to: &Path, flags: &[&str]) -> Result<()> {
    let mut source = from.as_os_str().to_owned();
    source.push("/.");
    let output = std::process::Command::new("cp")
        .args(flags)
        .arg(&source)
        .arg(to)
        .output()
        .context("cannot run cp")?;
    anyhow::ensure!(
        output.status.success(),
        "cannot copy {} to {}: {}",
        from.display(),
        to.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn unmount(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(target) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: `target` is NUL-terminated and outlives the call. Failure
        // (nothing mounted) is fine: callers check what is still mounted.
        unsafe { nix::libc::umount2(target.as_ptr(), nix::libc::MNT_DETACH) };
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unmount(_path: &Path) {}

/// Whether anything is mounted at or below `path`; yes when that cannot be
/// read, so nothing is deleted through a mount.
#[cfg(target_os = "linux")]
pub(crate) fn has_mounts_under(path: &Path) -> bool {
    std::fs::read_to_string(MOUNTINFO)
        .map(|info| mounts_under(&info, path))
        .unwrap_or(true)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn has_mounts_under(_path: &Path) -> bool {
    false
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mounts_under(mountinfo: &str, path: &Path) -> bool {
    mountinfo
        .lines()
        .filter_map(|line| line.split(' ').nth(MOUNTINFO_MOUNT_POINT))
        .any(|mount_point| Path::new(&unescape_mountinfo(mount_point)).starts_with(path))
}

/// Undo the octal escapes the kernel writes for space, tab, newline and
/// backslash in mountinfo paths.
fn unescape_mountinfo(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Delete the agent's root, upper and work directories. Never recurses
/// into a directory something is still mounted on: deleting through a
/// mount would delete what is mounted there.
fn teardown(layout: &RootLayout) {
    for dir in [&layout.rootfs, &layout.upper, &layout.work] {
        if !dir.exists() {
            continue;
        }
        if has_mounts_under(dir) {
            unmount(dir);
            if has_mounts_under(dir) {
                tracing::warn!(dir = %dir.display(), "still mounted; leaving it in place");
                continue;
            }
        }
        if let Err(e) = std::fs::remove_dir_all(dir) {
            tracing::warn!(dir = %dir.display(), error = %e, "cannot remove agent root");
        }
    }
}

/// Remove a whole run directory left behind by a dead agent.
pub(crate) fn remove_run_dir(run_dir: &Path) {
    let layout = RootLayout::in_run_dir(run_dir);
    unmount(&layout.rootfs);
    teardown(&layout);
    if has_mounts_under(run_dir) {
        tracing::warn!(dir = %run_dir.display(), "still mounted; leaving it in place");
        return;
    }
    let _ = std::fs::remove_dir_all(run_dir);
}

#[cfg(test)]
mod tests;
