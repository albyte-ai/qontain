fn main() {
    match pkg_config::probe_library("libkrun") {
        Ok(_) => {}
        Err(_) => {
            println!("cargo::rustc-link-lib=krun");
            println!(
                "cargo::warning=libkrun not found via pkg-config, assuming system library path"
            );
        }
    }
}
