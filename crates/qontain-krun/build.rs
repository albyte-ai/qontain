fn main() {
    match pkg_config::probe_library("libkrun") {
        Ok(_) => {}
        Err(_) => {
            // libkrun's `make install` defaults to /usr/local, which the linker
            // does not search on every distribution.
            for dir in ["/usr/local/lib64", "/usr/local/lib"] {
                if std::path::Path::new(dir).join("libkrun.so").exists()
                    || std::path::Path::new(dir).join("libkrun.dylib").exists()
                {
                    println!("cargo::rustc-link-search=native={dir}");
                }
            }
            println!("cargo::rustc-link-lib=krun");
            println!(
                "cargo::warning=libkrun not found via pkg-config, assuming system library path"
            );
        }
    }
}
