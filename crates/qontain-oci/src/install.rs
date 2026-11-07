use anyhow::{Context, Result};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Make `dir` exist with the content `fill` writes, all or nothing: `fill`
/// runs on a fresh `.staging-*` sibling that is renamed into place, under a
/// lock so concurrent installs of the same `dir` run `fill` once. A failed
/// `fill` leaves nothing behind.
pub(crate) fn install_dir(dir: &Path, fill: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let parent = dir.parent().context("install target has no parent")?;
    let name = dir
        .file_name()
        .context("install target has no name")?
        .to_string_lossy();
    let lock: File = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(parent.join(format!(".{name}.lock")))?;
    lock.lock()?;
    if dir.is_dir() {
        return Ok(());
    }
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
        .tempdir_in(parent)?;
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))?;
    fill(staging.path())?;
    std::fs::rename(staging.path(), dir)
        .with_context(|| format!("cannot install {}", dir.display()))?;
    let _ = staging.keep();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_installs_leave_nothing_and_retry() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rootfs");
        let err = install_dir(&target, |staging| {
            std::fs::write(staging.join("half"), b"x")?;
            anyhow::bail!("layer 2 is corrupt")
        });
        assert!(err.is_err());
        assert!(!target.exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".staging-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        install_dir(&target, |staging| {
            Ok(std::fs::write(staging.join("full"), b"x")?)
        })
        .unwrap();
        assert!(target.join("full").exists());
        install_dir(&target, |_| panic!("already installed")).unwrap();
    }

    #[test]
    fn concurrent_installs_fill_once() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rootfs");
        let fills = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    install_dir(&target, |staging| {
                        fills.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_millis(20));
                        Ok(std::fs::write(staging.join("f"), b"x")?)
                    })
                    .unwrap()
                });
            }
        });
        assert_eq!(fills.into_inner(), 1);
    }
}
