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

pub use filesystem::RootfsMode;
pub use namespace::IdMap;
pub use network::{BROKER_VIRTUAL_IP, cleanup_orphaned_veth, parse_direct_destinations};
pub use sandbox::{NativeContainer, NativeContainerConfig, SandboxOptions, VmmLaunch};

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
