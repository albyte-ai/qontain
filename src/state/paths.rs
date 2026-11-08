//! Where qontain keeps its per-user state, and how that state is protected.
//!
//! Everything lives under `~/.qontain`, which is private to its user (0700):
//! usage, run state, event logs and supervisor records reveal what agents did
//! and how to signal them. Which home that is:
//!
//! 1. `QONTAIN_HOME`, when set, names the state directory itself and wins
//!    over everything below.
//! 2. Run as root through sudo, the invoking user's home from the password
//!    database (`SUDO_UID`, else `SUDO_USER`), so `qontain build` as the user
//!    and `sudo qontain run` share images, and `qontain events`/`top` as the
//!    user see the sudo runs. What qontain creates there is handed to that
//!    user (`SUDO_UID`:`SUDO_GID`). A `HOME` other than root's or that user's
//!    was set deliberately and is used instead, as root's own state.
//! 3. `$HOME`, or the effective user's home from the password database when
//!    `HOME` is unset (root under systemd, cron or SSM).
//!
//! There is no shared fallback such as /tmp. `~/.qontain` and the
//! directories qontain makes in it are never followed through a symlink and
//! must belong to the state's user or root, so another user cannot redirect
//! or pre-plant them.

use anyhow::{Context, Result};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const PRIVATE_DIR_MODE: u32 = 0o700;
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Names the state directory explicitly, overriding every other rule.
pub const QONTAIN_HOME_ENV: &str = "QONTAIN_HOME";

/// A user's entry in the password database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// The uid and gid files are handed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// Where the state lives and whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateLocation {
    /// The `.qontain` directory.
    pub dir: PathBuf,
    /// The user the state belongs to: the state directory and what qontain
    /// creates in it must be owned by this uid or by root.
    pub user_uid: u32,
    /// Set when root works on behalf of a sudo user: directories and files
    /// qontain creates are chowned to this owner.
    pub hand_to: Option<Owner>,
}

/// The environment the resolution reads, separate from the process so it
/// can be tested.
#[derive(Debug, Clone, Default)]
pub struct StateEnv {
    pub qontain_home: Option<OsString>,
    pub home: Option<OsString>,
    pub sudo_uid: Option<OsString>,
    pub sudo_gid: Option<OsString>,
    pub sudo_user: Option<OsString>,
}

impl StateEnv {
    pub fn from_process() -> Self {
        Self {
            qontain_home: std::env::var_os(QONTAIN_HOME_ENV),
            home: std::env::var_os("HOME"),
            sudo_uid: std::env::var_os("SUDO_UID"),
            sudo_gid: std::env::var_os("SUDO_GID"),
            sudo_user: std::env::var_os("SUDO_USER"),
        }
    }
}

/// Password-database lookups, injectable for tests.
pub trait Passwd {
    fn by_uid(&self, uid: u32) -> Option<Account>;
    fn by_name(&self, name: &OsStr) -> Option<Account>;
}

struct SystemPasswd;

impl Passwd for SystemPasswd {
    /// Cached: the state location is resolved on every state write, and a
    /// directory service (LDAP, SSSD) can make each lookup slow.
    fn by_uid(&self, uid: u32) -> Option<Account> {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        static CACHE: OnceLock<Mutex<HashMap<u32, Option<Account>>>> = OnceLock::new();
        let mut cache = CACHE
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache
            .entry(uid)
            .or_insert_with(|| {
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                    .ok()
                    .flatten()
                    .map(account)
            })
            .clone()
    }

    fn by_name(&self, name: &OsStr) -> Option<Account> {
        nix::unistd::User::from_name(name.to_str()?)
            .ok()
            .flatten()
            .map(account)
    }
}

fn account(user: nix::unistd::User) -> Account {
    Account {
        uid: user.uid.as_raw(),
        gid: user.gid.as_raw(),
        home: user.dir,
    }
}

fn non_empty(value: &Option<OsString>) -> Option<&OsStr> {
    value.as_deref().filter(|v| !v.is_empty())
}

/// A home directory that can hold private state: absolute and not `/`.
fn usable_home(home: &Path) -> bool {
    home.is_absolute() && home != Path::new("/")
}

/// Decide where the state of a process with effective uid `euid` lives.
pub fn resolve_state(env: &StateEnv, euid: u32, passwd: &dyn Passwd) -> Result<StateLocation> {
    if let Some(dir) = non_empty(&env.qontain_home) {
        let dir = PathBuf::from(dir);
        anyhow::ensure!(
            usable_home(&dir),
            "{QONTAIN_HOME_ENV} must be an absolute path other than /, not {}",
            dir.display()
        );
        return Ok(StateLocation {
            dir,
            user_uid: euid,
            hand_to: None,
        });
    }

    let home = non_empty(&env.home).map(PathBuf::from);
    if euid == 0
        && let Some(user) = sudo_account(env, passwd)
    {
        let root_home = passwd.by_uid(0).map(|root| root.home);
        let chosen_elsewhere = home
            .as_ref()
            .is_some_and(|h| *h != user.home && Some(h) != root_home.as_ref());
        if !chosen_elsewhere {
            let gid = non_empty(&env.sudo_gid)
                .and_then(|g| g.to_str()?.parse().ok())
                .unwrap_or(user.gid);
            return Ok(StateLocation {
                dir: user.home.join(".qontain"),
                user_uid: user.uid,
                hand_to: Some(Owner { uid: user.uid, gid }),
            });
        }
    }

    let home = match home {
        Some(home) => home,
        None => passwd
            .by_uid(euid)
            .map(|account| account.home)
            .filter(|dir| usable_home(dir))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "HOME is not set and the user has no home directory: qontain keeps its state in $HOME/.qontain (or {QONTAIN_HOME_ENV}) and will not use a shared directory instead"
                )
            })?,
    };
    Ok(StateLocation {
        dir: home.join(".qontain"),
        user_uid: euid,
        hand_to: None,
    })
}

/// The real, non-root user sudo was invoked by, if any.
fn sudo_account(env: &StateEnv, passwd: &dyn Passwd) -> Option<Account> {
    let account = match non_empty(&env.sudo_uid) {
        Some(uid) => passwd.by_uid(uid.to_str()?.parse().ok()?)?,
        None => passwd.by_name(non_empty(&env.sudo_user)?)?,
    };
    (account.uid != 0 && usable_home(&account.home)).then_some(account)
}

/// Where this process keeps its state.
pub fn state_location() -> Result<StateLocation> {
    resolve_state(
        &StateEnv::from_process(),
        nix::unistd::geteuid().as_raw(),
        &SystemPasswd,
    )
}

/// `~/.qontain`, created private to its user if missing.
pub fn qontain_dir() -> Result<PathBuf> {
    let location = state_location()?;
    ensure_state_root(&location)?;
    Ok(location.dir)
}

/// A private directory under `~/.qontain`, e.g. `events`.
pub fn qontain_subdir(name: &str) -> Result<PathBuf> {
    let location = state_location()?;
    ensure_state_root(&location)?;
    let dir = location.dir.join(name);
    secure_dir(&location, &dir)?;
    Ok(dir)
}

/// Create the state directory (and any missing parents) and check it.
pub fn ensure_state_root(location: &StateLocation) -> Result<()> {
    if let Some(parent) = location.dir.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(PRIVATE_DIR_MODE)
            .create(parent)
            .with_context(|| format!("Failed to create {}", parent.display()))?;
    }
    let dir = secure_dir(location, &location.dir)?;
    let mode = dir.metadata()?.permissions().mode() & 0o777;
    if mode != PRIVATE_DIR_MODE {
        dir.set_permissions(fs::Permissions::from_mode(PRIVATE_DIR_MODE))
            .with_context(|| {
                format!("Failed to restrict {} to its owner", location.dir.display())
            })?;
    }
    Ok(())
}

/// Create `dir` (one level, mode 0700) if it is missing, then open it
/// without following a symlink and check it belongs to the state's user or
/// root. A directory this call created is handed to `location.hand_to`.
pub fn secure_dir(location: &StateLocation, dir: &Path) -> Result<fs::File> {
    let created = match fs::DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e).with_context(|| format!("Failed to create {}", dir.display())),
    };
    let refuse = |why: &str| {
        anyhow::anyhow!(
            "refusing to use {}: {why}; qontain keeps private state there. Move it aside, or set {QONTAIN_HOME_ENV}",
            dir.display()
        )
    };
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("Failed to inspect {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        return Err(refuse("it is a symlink"));
    }
    if !meta.is_dir() {
        return Err(refuse("it is not a directory"));
    }
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_DIRECTORY | nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(nix::libc::ELOOP) => refuse("it is a symlink"),
            Some(nix::libc::ENOTDIR) => refuse("it is not a directory"),
            _ => anyhow::Error::new(e).context(format!("Failed to open {}", dir.display())),
        })?;
    let uid = opened.metadata()?.uid();
    if uid != location.user_uid && uid != 0 {
        return Err(refuse(&format!(
            "it is owned by uid {uid}, not by uid {} or root",
            location.user_uid
        )));
    }
    if created && let Some(owner) = location.hand_to {
        std::os::unix::fs::fchown(&opened, Some(owner.uid), Some(owner.gid))
            .with_context(|| format!("Failed to hand {} to uid {}", dir.display(), owner.uid))?;
    }
    Ok(opened)
}

/// Create `dir` and any missing parents with mode 0700. Existing directories
/// keep their permissions: callers may pass paths they do not own. Inside
/// the state directory every level is checked like `~/.qontain` itself and
/// handed to the sudo user when qontain creates it.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    if let Some((location, rest)) = within_state(dir) {
        ensure_state_root(&location)?;
        let mut current = location.dir.clone();
        for part in rest.components() {
            match part {
                Component::Normal(name) => current.push(name),
                _ => anyhow::bail!("{} is not a plain path", dir.display()),
            }
            secure_dir(&location, &current)?;
        }
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(dir)
        .with_context(|| format!("Failed to create {}", dir.display()))
}

/// The state location and the part of `path` below it, when `path` lies in
/// this process's state directory.
fn within_state(path: &Path) -> Option<(StateLocation, PathBuf)> {
    let location = state_location().ok()?;
    let rest = path.strip_prefix(&location.dir).ok()?.to_path_buf();
    Some((location, rest))
}

/// Hand a file qontain just created at `path` to the sudo user whose state
/// directory it is in. Does nothing outside the state directory or when
/// qontain is not working for a sudo user.
pub fn hand_to_state_owner(file: &fs::File, path: &Path) -> Result<()> {
    if let Some((location, _)) = within_state(path)
        && let Some(owner) = location.hand_to
    {
        std::os::unix::fs::fchown(file, Some(owner.uid), Some(owner.gid))
            .with_context(|| format!("Failed to hand {} to uid {}", path.display(), owner.uid))?;
    }
    Ok(())
}

/// Open `path` for appending, creating it with mode 0600. A symlink at
/// `path` is refused rather than followed.
pub fn open_private_append(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(PRIVATE_FILE_MODE)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    hand_to_state_owner(&file, path)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A password database of (uid, gid, home) entries keyed by name.
    struct FakePasswd(HashMap<&'static str, Account>);

    impl FakePasswd {
        fn standard() -> Self {
            let entry = |uid, gid, home: &str| Account {
                uid,
                gid,
                home: home.into(),
            };
            Self(HashMap::from([
                ("root", entry(0, 0, "/root")),
                ("alice", entry(1000, 1000, "/home/alice")),
                ("nohome", entry(1001, 1001, "/")),
            ]))
        }
    }

    impl Passwd for FakePasswd {
        fn by_uid(&self, uid: u32) -> Option<Account> {
            self.0.values().find(|a| a.uid == uid).cloned()
        }
        fn by_name(&self, name: &OsStr) -> Option<Account> {
            self.0.get(name.to_str()?).cloned()
        }
    }

    fn env(pairs: &[(&str, &str)]) -> StateEnv {
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| OsString::from(v))
        };
        StateEnv {
            qontain_home: get("QONTAIN_HOME"),
            home: get("HOME"),
            sudo_uid: get("SUDO_UID"),
            sudo_gid: get("SUDO_GID"),
            sudo_user: get("SUDO_USER"),
        }
    }

    fn resolve(pairs: &[(&str, &str)], euid: u32) -> Result<StateLocation> {
        resolve_state(&env(pairs), euid, &FakePasswd::standard())
    }

    fn own(dir: &str, uid: u32) -> StateLocation {
        StateLocation {
            dir: dir.into(),
            user_uid: uid,
            hand_to: None,
        }
    }

    #[test]
    fn a_plain_user_keeps_state_in_their_home() {
        assert_eq!(
            resolve(&[("HOME", "/home/u")], 1000).unwrap(),
            own("/home/u/.qontain", 1000)
        );
        // Without sudo, SUDO_* in the environment are ignored.
        assert_eq!(
            resolve(&[("HOME", "/home/u"), ("SUDO_UID", "1001")], 1000).unwrap(),
            own("/home/u/.qontain", 1000)
        );
    }

    #[test]
    fn a_missing_home_falls_back_to_the_users_own_home_never_a_shared_one() {
        for pairs in [&[][..], &[("HOME", "")][..]] {
            assert_eq!(resolve(pairs, 0).unwrap(), own("/root/.qontain", 0));
            // No entry, or a home of "/".
            for euid in [4242, 1001] {
                let err = resolve(pairs, euid).unwrap_err().to_string();
                assert!(err.contains("HOME is not set"), "{err}");
            }
        }
    }

    #[test]
    fn sudo_uses_the_invoking_users_home_and_hands_files_to_them() {
        let alice = StateLocation {
            dir: "/home/alice/.qontain".into(),
            user_uid: 1000,
            hand_to: Some(Owner {
                uid: 1000,
                gid: 1000,
            }),
        };
        // HOME reset to root's by sudo, kept as the user's, or unset.
        for home in ["/root", "/home/alice", ""] {
            let pairs = [("HOME", home), ("SUDO_UID", "1000"), ("SUDO_USER", "alice")];
            assert_eq!(resolve(&pairs, 0).unwrap(), alice, "HOME={home}");
        }
        // SUDO_USER alone is enough; SUDO_GID picks the group.
        let by_name = resolve(&[("SUDO_USER", "alice"), ("SUDO_GID", "50")], 0).unwrap();
        assert_eq!(by_name.dir, alice.dir);
        assert_eq!(by_name.hand_to, Some(Owner { uid: 1000, gid: 50 }));
    }

    #[test]
    fn sudo_without_a_real_non_root_user_keeps_roots_own_state() {
        for pairs in [
            &[("HOME", "/root"), ("SUDO_UID", "0")][..],
            &[("HOME", "/root"), ("SUDO_UID", "4242")][..],
            &[
                ("HOME", "/root"),
                ("SUDO_UID", "not-a-uid"),
                ("SUDO_USER", "alice"),
            ][..],
            &[("HOME", "/root"), ("SUDO_USER", "nobody-here")][..],
            &[("HOME", "/root"), ("SUDO_UID", "1001")][..], // home is "/"
        ] {
            assert_eq!(
                resolve(pairs, 0).unwrap(),
                own("/root/.qontain", 0),
                "{pairs:?}"
            );
        }
    }

    #[test]
    fn a_deliberately_chosen_home_under_sudo_is_used_as_roots() {
        let pairs = [("HOME", "/srv/ci"), ("SUDO_UID", "1000")];
        assert_eq!(resolve(&pairs, 0).unwrap(), own("/srv/ci/.qontain", 0));
    }

    #[test]
    fn qontain_home_overrides_everything() {
        for (pairs, euid) in [
            (
                &[("QONTAIN_HOME", "/var/lib/q"), ("HOME", "/home/u")][..],
                1000,
            ),
            (
                &[("QONTAIN_HOME", "/var/lib/q"), ("SUDO_UID", "1000")][..],
                0,
            ),
        ] {
            assert_eq!(resolve(pairs, euid).unwrap(), own("/var/lib/q", euid));
        }
        for bad in ["relative/dir", "/"] {
            let err = resolve(&[("QONTAIN_HOME", bad)], 1000).unwrap_err();
            assert!(err.to_string().contains("QONTAIN_HOME"), "{err}");
        }
        // Empty means unset.
        assert_eq!(
            resolve(&[("QONTAIN_HOME", ""), ("HOME", "/home/u")], 1000).unwrap(),
            own("/home/u/.qontain", 1000)
        );
    }

    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    #[test]
    fn the_state_root_is_created_private_and_reused() {
        let home = tempfile::tempdir().unwrap();
        let location = own(home.path().join(".qontain").to_str().unwrap(), me());
        ensure_state_root(&location).unwrap();
        fs::set_permissions(&location.dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_state_root(&location).unwrap();
        let mode = fs::metadata(&location.dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, PRIVATE_DIR_MODE);
        secure_dir(&location, &location.dir.join("events")).unwrap();
        assert!(location.dir.join("events").is_dir());
    }

    #[test]
    fn directories_created_for_a_sudo_user_are_handed_to_them() {
        let home = tempfile::tempdir().unwrap();
        // Only root can give a directory away; anyone can "give" it to
        // themselves, which still runs the hand-off.
        let owner = if me() == 0 {
            Owner {
                uid: 4242,
                gid: 4343,
            }
        } else {
            Owner {
                uid: me(),
                gid: nix::unistd::getegid().as_raw(),
            }
        };
        let location = StateLocation {
            dir: home.path().join(".qontain"),
            user_uid: owner.uid,
            hand_to: Some(owner),
        };
        ensure_state_root(&location).unwrap();
        secure_dir(&location, &location.dir.join("events")).unwrap();
        for dir in [location.dir.clone(), location.dir.join("events")] {
            let meta = fs::metadata(&dir).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (owner.uid, owner.gid));
        }
    }

    #[test]
    fn a_symlinked_state_directory_is_refused_not_followed() {
        let home = tempfile::tempdir().unwrap();
        let elsewhere = home.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        let dir = home.path().join(".qontain");
        std::os::unix::fs::symlink(&elsewhere, &dir).unwrap();
        let location = own(dir.to_str().unwrap(), me());
        let err = ensure_state_root(&location).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");

        // A planted subdirectory symlink, too.
        fs::remove_file(&dir).unwrap();
        ensure_state_root(&location).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join("events")).unwrap();
        let err = secure_dir(&location, &dir.join("events")).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);

        // A file where a directory belongs.
        fs::write(dir.join("logs"), "").unwrap();
        let err = secure_dir(&location, &dir.join("logs")).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    #[test]
    fn a_state_directory_owned_by_another_user_is_refused() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".qontain");
        fs::create_dir(&dir).unwrap();
        // Pretend the state belongs to a different, non-root user: the
        // directory (owned by this test's uid) is then someone else's.
        let other = if me() == 1234 { 1235 } else { 1234 };
        let location = own(dir.to_str().unwrap(), other);
        if me() == 0 {
            // Root-owned is always accepted; give it to a third user.
            std::os::unix::fs::chown(&dir, Some(other + 1), None).unwrap();
        }
        let err = ensure_state_root(&location).unwrap_err().to_string();
        assert!(err.contains("owned by uid"), "{err}");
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

    #[test]
    fn appending_refuses_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "").unwrap();
        let link = dir.path().join("log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_private_append(&link).is_err());
    }
}
