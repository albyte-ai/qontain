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
mod tests;
