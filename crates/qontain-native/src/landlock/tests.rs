use super::*;
use rstest::rstest;

/// A scratch directory with `allowed/` and `denied/`, removed afterwards.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("qontain-landlock-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["allowed", "denied"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const DIRECTORY_RIGHTS_V2: u64 = ACCESS_FS_WRITE_FILE
    | ACCESS_FS_REMOVE_DIR
    | ACCESS_FS_REMOVE_FILE
    | ACCESS_FS_MAKE_CHAR
    | ACCESS_FS_MAKE_DIR
    | ACCESS_FS_MAKE_REG
    | ACCESS_FS_MAKE_SOCK
    | ACCESS_FS_MAKE_FIFO
    | ACCESS_FS_MAKE_BLOCK
    | ACCESS_FS_MAKE_SYM
    | ACCESS_FS_REFER;

#[rstest]
#[case::abi_2(2, ACCESS_FS_WRITE_FILE, DIRECTORY_RIGHTS_V2)]
#[case::abi_3_adds_truncate(
    3,
    ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE,
    DIRECTORY_RIGHTS_V2 | ACCESS_FS_TRUNCATE
)]
#[case::later_abis_keep_them(
    5,
    ACCESS_FS_WRITE_FILE | ACCESS_FS_TRUNCATE,
    DIRECTORY_RIGHTS_V2 | ACCESS_FS_TRUNCATE
)]
fn each_abi_handles_every_write_right_it_knows(
    #[case] abi: u32,
    #[case] file: u64,
    #[case] directory: u64,
) {
    assert_eq!(file_rights(abi), file);
    assert_eq!(handled_rights(abi), directory);
    let policy = WritePolicy::for_paths(abi, &[]).unwrap();
    assert_eq!(policy.allowed_rights(false), file);
    assert_eq!(policy.allowed_rights(true), directory);
}

#[test]
fn abi_1_cannot_grant_renames_across_directories_and_handles_no_refer() {
    assert_eq!(handled_rights(1) & ACCESS_FS_REFER, 0);
}

#[rstest]
#[case::none(None, None)]
#[case::abi_1(Some(1), None)]
#[case::abi_2(Some(2), Some(2))]
#[case::abi_4(Some(4), Some(4))]
fn landlock_is_used_from_abi_2(#[case] kernel: Option<u32>, #[case] used: Option<u32>) {
    assert_eq!(usable(kernel), used);
    let policy = WritePolicy::with_abi(kernel, &[]).unwrap();
    assert_eq!(policy.map(|p| p.abi), used);
    let policy = WritePolicy::for_view_with_abi(kernel, &[]).unwrap();
    assert_eq!(policy.map(|p| p.abi), used);
}

#[test]
fn only_writable_paths_that_exist_get_a_rule_with_their_kind() {
    let scratch = Scratch::new("paths");
    let file = scratch.0.join("allowed/file");
    std::fs::write(&file, "").unwrap();
    let policy = WritePolicy::with_abi(
        Some(MIN_ABI),
        &[
            scratch.0.join("allowed"),
            file.clone(),
            scratch.0.join("missing"),
        ],
    )
    .unwrap()
    .unwrap();
    let paths: Vec<(&[u8], bool)> = policy
        .paths
        .iter()
        .map(|(p, is_dir)| (p.as_bytes(), *is_dir))
        .collect();
    assert_eq!(
        paths,
        [
            (scratch.0.join("allowed").as_os_str().as_bytes(), true),
            (file.as_os_str().as_bytes(), false),
        ]
    );
}

#[test]
fn a_view_keeps_paths_that_exist_only_in_the_view() {
    let policy = WritePolicy::for_view_with_abi(
        Some(MIN_ABI),
        &[("/vm/root".into(), true), ("/dev/kvm".into(), false)],
    )
    .unwrap()
    .unwrap();
    assert_eq!(policy.paths.len(), 2);
    assert_eq!(policy.paths[0], (c"/vm/root".to_owned(), true));
}

#[test]
fn a_path_with_a_nul_byte_is_an_error() {
    let error = WritePolicy::for_view_with_abi(Some(MIN_ABI), &[("/vm/\0x".into(), true)])
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("NUL byte"), "{error}");
}

#[test]
fn the_vmm_writes_only_kvm_and_null_among_devices() {
    assert_eq!(
        vmm_device_paths(),
        [Path::new("/dev/kvm"), Path::new("/dev/null")]
    );
}

#[test]
fn this_kernels_abi_decides_whether_there_is_a_policy() {
    let scratch = Scratch::new("kernel");
    let policy = WritePolicy::new(std::slice::from_ref(&scratch.0)).unwrap();
    assert_eq!(policy.is_some(), usable(abi_version()).is_some());
    let view = WritePolicy::for_view(&[]).unwrap();
    assert_eq!(view.is_some(), usable(abi_version()).is_some());
}

/// Needs Landlock ABI 2 (Linux 5.19+), not root.
#[test]
fn writes_outside_the_allowed_tree_are_denied() {
    let scratch = Scratch::new("enforce");
    let (allowed, denied) = (scratch.0.join("allowed"), scratch.0.join("denied"));
    let Some(policy) = WritePolicy::new(std::slice::from_ref(&allowed)).unwrap() else {
        eprintln!("SKIP: kernel has no Landlock ABI {MIN_ABI}+");
        return;
    };
    let path = |p: PathBuf| CString::new(p.as_os_str().as_bytes()).unwrap();
    let (ok_path, denied_path) = (path(allowed.join("f")), path(denied.join("f")));
    // SAFETY: the child makes only async-signal-safe calls and exits.
    match unsafe { libc::fork() } {
        0 => {
            let create = |p: &CString| {
                // SAFETY: `p` is a NUL-terminated path.
                unsafe { libc::open(p.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600) }
            };
            let code = if policy.apply_after_fork().is_err() {
                10
            } else if create(&ok_path) < 0 {
                11
            } else if create(&denied_path) >= 0 || child::errno() != libc::EACCES {
                12
            } else {
                0
            };
            child::exit_now(code)
        }
        pid => {
            let mut status = 0;
            // SAFETY: waits for the child just forked.
            unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(child::exit_code(status), 0, "Landlock probe failed");
        }
    }
}
