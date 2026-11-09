pub mod cgroup;
mod child;
mod exec;
pub mod filesystem;
pub mod landlock;
pub mod namespace;
pub mod network;
mod process;
pub mod sandbox;
pub mod seccomp;
pub mod view;

pub use filesystem::RootfsMode;
pub use namespace::IdMap;
pub use network::{
    AgentRange, BROKER_VIRTUAL_IP, cleanup_orphaned_veth, parse_direct_destinations,
};
pub use sandbox::{
    NativeContainer, NativeContainerConfig, SandboxNetwork, SandboxOptions, VmmLaunch,
};
pub use view::{ViewBind, VmmView};

/// Set to 1 where root-gated tests must run (CI's privileged job, the e2e
/// host): a test that would skip fails instead, so "ok" means it ran.
pub const REQUIRE_PRIVILEGED_TESTS_ENV: &str = "QONTAIN_REQUIRE_PRIVILEGED_TESTS";

/// For root-gated tests: report why the test cannot run here and return,
/// so the caller can skip it, or panic when [`REQUIRE_PRIVILEGED_TESTS_ENV`]
/// is 1.
pub fn skip_privileged_test(reason: &str) {
    assert!(
        !privileged_tests_required(),
        "{reason}, and {REQUIRE_PRIVILEGED_TESTS_ENV}=1 forbids skipping"
    );
    eprintln!("SKIP: {reason}");
}

fn privileged_tests_required() -> bool {
    std::env::var(REQUIRE_PRIVILEGED_TESTS_ENV).is_ok_and(|v| v == "1")
}

/// Longest sandbox name: the kernel's hostname limit (HOST_NAME_MAX).
const MAX_NAME_LEN: usize = 64;

/// Sandbox names become a hostname, a cgroup directory and a layer
/// directory, so they must be a single, plain path component.
pub(crate) fn validate_name(name: &str) -> anyhow::Result<()> {
    let plain = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if name.is_empty() || name.len() > MAX_NAME_LEN || !plain || name.starts_with('.') {
        anyhow::bail!(
            "invalid sandbox name {name:?}: use 1-{MAX_NAME_LEN} letters, digits, '-', '_' \
             or '.', not starting with '.'"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_required_privileged_test_fails_instead_of_skipping() {
        // The variable is read per call, so a child process sees its own.
        if std::env::var_os("QONTAIN_SKIP_PROBE").is_some() {
            super::skip_privileged_test("probe");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let run = |required: &str| {
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "--nocapture",
                    "tests::a_required_privileged_test_fails_instead_of_skipping",
                ])
                .env("QONTAIN_SKIP_PROBE", "1")
                .env(super::REQUIRE_PRIVILEGED_TESTS_ENV, required)
                .output()
                .unwrap()
        };
        let skipped = run("0");
        assert!(skipped.status.success());
        assert!(String::from_utf8_lossy(&skipped.stderr).contains("SKIP: probe"));
        let required = run("1");
        assert!(!required.status.success(), "a required test skipped");
    }

    #[test]
    fn names_are_single_plain_components() {
        for good in ["agent", "probe-1f2e", "web_1", "a.b"] {
            super::validate_name(good).unwrap();
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "a b",
            "a\0b",
            &"x".repeat(65),
        ] {
            assert!(super::validate_name(bad).is_err(), "{bad:?}");
        }
    }
}
