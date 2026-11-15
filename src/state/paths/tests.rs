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

#[test]
fn the_stable_hash_is_fnv1a_and_differs_per_path() {
    assert_eq!(stable_hash(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(stable_hash(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_ne!(
        stable_hash(b"/a/qontain-compose.yaml"),
        stable_hash(b"/b/qontain-compose.yaml")
    );
}
