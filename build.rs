//! `native_sandbox` and `krun_sandbox` (the namespace-sandboxed VMM) exist
//! only on Linux. `krun_any` is the krun feature on Linux or macOS;
//! `krun_macos` is the macOS VMM path, which has no namespace sandbox.
//!
//! Only cargo-provided variables (target OS, enabled features) are read, and
//! cargo reruns the script whenever those change, so no
//! `rerun-if-env-changed` is needed.
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(native_sandbox)");
    println!("cargo::rustc-check-cfg=cfg(krun_sandbox)");
    println!("cargo::rustc-check-cfg=cfg(krun_any)");
    println!("cargo::rustc-check-cfg=cfg(krun_macos)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let linux = os == "linux";
    let macos = os == "macos";
    let krun = std::env::var_os("CARGO_FEATURE_KRUN").is_some();
    let native = std::env::var_os("CARGO_FEATURE_NATIVE").is_some();
    if krun && (linux || macos) {
        println!("cargo::rustc-cfg=krun_any");
    }
    if krun && macos {
        println!("cargo::rustc-cfg=krun_macos");
    }
    if linux && native {
        println!("cargo::rustc-cfg=native_sandbox");
    }
    if linux && krun {
        println!("cargo::rustc-cfg=krun_sandbox");
    }
}
