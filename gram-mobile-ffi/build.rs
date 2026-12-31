fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // Android 15+ devices can use 16 KiB memory pages. Link every produced
        // shared library with a compatible maximum/common page size so the
        // packaged .so loads on both 4 KiB and 16 KiB page-size devices.
        for flag in [
            "-Wl,-z,max-page-size=16384",
            "-Wl,-z,common-page-size=16384",
        ] {
            println!("cargo:rustc-cdylib-link-arg={flag}");
            println!("cargo:rustc-link-arg={flag}");
        }
    }
}
