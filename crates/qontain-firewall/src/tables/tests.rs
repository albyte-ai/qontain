use super::*;

// SAFETY: geteuid(2) takes no arguments and cannot fail, so every call is sound.
unsafe extern "C" {
    safe fn geteuid() -> u32;
}

fn is_root() -> bool {
    geteuid() == 0
}

/// Without root iptables cannot take its lock or read the tables: the
/// failure must come back as an error naming the tool, never as an empty
/// listing (which would read as "every rule is gone") or a success.
#[test]
fn without_root_listing_and_changing_tables_fail_with_the_tools_error() {
    if is_root() {
        eprintln!("SKIP: running as root, where iptables succeeds");
        return;
    }
    for family in [Family::V4, Family::V6] {
        let tool = family.tool();
        let Err(listed) = System.list(family, "filter") else {
            panic!("{tool} listed the tables without root");
        };
        let applied = System
            .apply(
                family,
                &["-t".into(), "filter".into(), "-N".into(), "X".into()],
            )
            .unwrap_err();
        for error in [listed.to_string(), applied.to_string()] {
            assert!(error.contains(tool), "{error}");
        }
    }
}
