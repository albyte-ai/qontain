//! `native_sandbox` / `krun_sandbox`: the native and microVM backends are
//! enabled by their features but only exist on Linux.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(native_sandbox)");
    println!("cargo::rustc-check-cfg=cfg(krun_sandbox)");
    let linux = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux");
    if linux && std::env::var_os("CARGO_FEATURE_NATIVE").is_some() {
        println!("cargo::rustc-cfg=native_sandbox");
    }
    if linux && std::env::var_os("CARGO_FEATURE_KRUN").is_some() {
        println!("cargo::rustc-cfg=krun_sandbox");
    }
}
