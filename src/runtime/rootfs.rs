//! Each agent's own root filesystem, so no agent ever runs on (or writes
//! into) the shared image cache, where its changes would leak into every
//! later agent started from the same image.
//!
//! - Linux: an overlayfs on the host, lower = the cached image, upper and
//!   work directories in the agent's run directory. Mounting needs
//!   privilege; without it the image is copied (reflinked where the
//!   filesystem supports it).
//! - macOS: an APFS clone (`cp -c`), which shares blocks until written.
//!
//! Only the vsock microVM backend builds a whole root this way; the native
//! sandbox only needs the upper directory.
#![cfg_attr(not(krun_any), allow(dead_code))]

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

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
            rootfs: run_dir.join("rootfs"),
            upper: run_dir.join("upper"),
            work: run_dir.join("work"),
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

#[cfg(target_os = "linux")]
fn mount_or_copy(image: &Path, layout: &RootLayout) -> Result<RootKind> {
    std::fs::create_dir_all(&layout.upper)?;
    std::fs::create_dir_all(&layout.work)?;
    match mount_overlay(image, layout) {
        Ok(()) => return Ok(RootKind::Overlay),
        Err(e) => {
            tracing::info!(error = %e, "overlay unavailable; copying the image for the agent")
        }
    }
    let _ = std::fs::remove_dir(&layout.upper);
    let _ = std::fs::remove_dir(&layout.work);
    copy_tree(image, &layout.rootfs, &["-a", "--reflink=auto"])?;
    Ok(RootKind::Copy)
}

#[cfg(target_os = "macos")]
fn mount_or_copy(image: &Path, layout: &RootLayout) -> Result<RootKind> {
    copy_tree(image, &layout.rootfs, &["-c", "-R", "-p"])?;
    Ok(RootKind::Copy)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn mount_or_copy(image: &Path, layout: &RootLayout) -> Result<RootKind> {
    copy_tree(image, &layout.rootfs, &["-R", "-p"])?;
    Ok(RootKind::Copy)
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
    let ret = unsafe {
        nix::libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            source.as_ptr(),
            nix::libc::MS_NODEV,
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
        unsafe { nix::libc::umount2(target.as_ptr(), nix::libc::MNT_DETACH) };
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn unmount(_path: &Path) {}

/// Whether anything is mounted at or below `path`.
#[cfg(target_os = "linux")]
pub(crate) fn has_mounts_under(path: &Path) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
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
        .filter_map(|line| line.split(' ').nth(4))
        .any(|mount_point| Path::new(&unescape_mountinfo(mount_point)).starts_with(path))
}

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

/// The overlay upper directory a native (TSI) agent's writes go to, so the
/// sandbox can mount the cached image read-only beneath it.
///
/// The sandbox crate does not take an upper directory yet; until it does
/// this only creates and removes the directory.
#[derive(Debug)]
pub(crate) struct UpperDir(PathBuf);

impl UpperDir {
    pub(crate) fn create(run_dir: &Path) -> Result<Self> {
        let layout = RootLayout::in_run_dir(run_dir);
        let _ = std::fs::remove_dir_all(&layout.upper);
        std::fs::create_dir_all(&layout.upper)
            .with_context(|| format!("cannot create {}", layout.upper.display()))?;
        Ok(Self(layout.upper))
    }

    #[allow(dead_code)]
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for UpperDir {
    fn drop(&mut self) {
        if !has_mounts_under(&self.0) {
            let _ = std::fs::remove_dir_all(&self.0);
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
mod tests {
    use super::*;

    fn image() -> tempfile::TempDir {
        let image = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(image.path().join("etc")).unwrap();
        std::fs::write(image.path().join("etc/os-release"), "ID=test\n").unwrap();
        image
    }

    #[test]
    fn the_agent_root_is_not_the_image_cache() {
        let image = image();
        let run = tempfile::tempdir().unwrap();
        let root = AgentRoot::prepare(image.path(), &run.path().join("worker")).unwrap();
        assert_ne!(root.path(), image.path());
        assert!(root.path().starts_with(run.path()));
        assert_eq!(
            std::fs::read_to_string(root.path().join("etc/os-release")).unwrap(),
            "ID=test\n"
        );

        // What the agent writes stays in its own root.
        std::fs::write(root.path().join("etc/os-release"), "ID=evil\n").unwrap();
        std::fs::write(root.path().join(".qontain-guest"), "helper").unwrap();
        assert_eq!(
            std::fs::read_to_string(image.path().join("etc/os-release")).unwrap(),
            "ID=test\n"
        );
        assert!(!image.path().join(".qontain-guest").exists());

        let path = root.path().to_path_buf();
        drop(root);
        assert!(!path.exists(), "agent root left behind");
        assert!(image.path().join("etc/os-release").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn without_privilege_the_image_is_copied() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let image = image();
        let run = tempfile::tempdir().unwrap();
        let root = AgentRoot::prepare(image.path(), run.path()).unwrap();
        assert_eq!(root.kind(), RootKind::Copy);
    }

    #[test]
    fn a_run_dir_inside_the_cache_is_refused() {
        let image = image();
        assert!(AgentRoot::prepare(image.path(), &image.path().join("run/x")).is_err());
    }

    #[test]
    fn mount_points_below_a_directory_are_found() {
        let info = "36 35 98:0 / /home/u/.qontain/run/a/rootfs rw - overlay overlay rw\n\
                    37 35 98:0 / /home/u/with\\040space rw - ext4 /dev/x rw\n";
        assert!(mounts_under(info, Path::new("/home/u/.qontain/run/a")));
        assert!(!mounts_under(info, Path::new("/home/u/.qontain/run/b")));
        assert!(mounts_under(info, Path::new("/home/u/with space")));
    }

    #[test]
    fn the_upper_dir_is_created_and_removed() {
        let run = tempfile::tempdir().unwrap();
        let upper = UpperDir::create(run.path()).unwrap();
        assert!(upper.path().is_dir());
        let path = upper.path().to_path_buf();
        drop(upper);
        assert!(!path.exists());
    }
}
