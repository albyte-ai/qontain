//! Where qontain keeps its per-user state, and how that state is protected.
//!
//! Everything lives under `$HOME/.qontain` (the user's home directory from
//! the password database when `HOME` is unset), which is private to the user
//! (0700): usage, run state, event logs and supervisor records reveal what
//! agents did and how to signal them.

use anyhow::{Context, Result};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const PRIVATE_DIR_MODE: u32 = 0o700;
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// `$HOME/.qontain`, created private to the user if missing.
pub fn qontain_dir() -> Result<PathBuf> {
    let dir = qontain_dir_in(std::env::var_os("HOME"), passwd_home)?;
    create_private_dir(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE))
        .with_context(|| format!("Failed to restrict {} to its owner", dir.display()))?;
    Ok(dir)
}

/// A private directory under `$HOME/.qontain`, e.g. `events`.
pub fn qontain_subdir(name: &str) -> Result<PathBuf> {
    let dir = qontain_dir()?.join(name);
    create_private_dir(&dir)?;
    Ok(dir)
}

/// The `.qontain` directory for a given `HOME` value, or, when `HOME` is
/// unset or empty (root under systemd, cron or SSM), for the home directory
/// `passwd_home` reports for the user. There is no other fallback: a shared
/// directory such as /tmp would let other users read or plant qontain state.
pub fn qontain_dir_in(
    home: Option<OsString>,
    passwd_home: impl FnOnce() -> Option<PathBuf>,
) -> Result<PathBuf> {
    let home = match home {
        Some(home) if !home.is_empty() => PathBuf::from(home),
        _ => passwd_home()
            .filter(|dir| dir.is_absolute() && dir != Path::new("/"))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "HOME is not set and the user has no home directory: qontain keeps its state in $HOME/.qontain and will not use a shared directory instead"
                )
            })?,
    };
    Ok(home.join(".qontain"))
}

/// The effective user's home directory from the password database.
fn passwd_home() -> Option<PathBuf> {
    nix::unistd::User::from_uid(nix::unistd::geteuid())
        .ok()
        .flatten()
        .map(|user| user.dir)
}

/// Create `dir` and any missing parents with mode 0700. Existing directories
/// keep their permissions: callers may pass paths they do not own.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(dir)
        .with_context(|| format!("Failed to create {}", dir.display()))
}

/// Open `path` for appending, creating it with mode 0600.
pub fn open_private_append(path: &Path) -> Result<fs::File> {
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(PRIVATE_FILE_MODE)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_home_falls_back_to_the_users_own_home_never_a_shared_one() {
        for home in [None, Some(OsString::new())] {
            assert_eq!(
                qontain_dir_in(home.clone(), || Some("/root".into())).unwrap(),
                PathBuf::from("/root/.qontain")
            );
            for passwd in [None, Some("/".into()), Some("relative".into())] {
                let err = qontain_dir_in(home.clone(), || passwd)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("HOME is not set"), "{err}");
            }
        }
        assert_eq!(
            qontain_dir_in(Some("/home/u".into()), || panic!("HOME is set")).unwrap(),
            PathBuf::from("/home/u/.qontain")
        );
    }

    #[test]
    fn created_directories_and_files_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b");
        create_private_dir(&nested).unwrap();
        for d in [dir.path().join("a"), nested.clone()] {
            let mode = fs::metadata(&d).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, PRIVATE_DIR_MODE, "{}", d.display());
        }
        let file = nested.join("log");
        open_private_append(&file).unwrap();
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, PRIVATE_FILE_MODE);
    }
}
