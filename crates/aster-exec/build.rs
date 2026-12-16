fn main() {
    // Only `policy` links the native library (through ax-runtime);
    // `telemetry` uses the tracing crates alone since 0d5dc53.
    if std::env::var_os("CARGO_FEATURE_POLICY").is_none() {
        return;
    }
    // The static Portal composite needs no runtime search path; the
    // standalone Aster library (no workspace transfer) is found by rpath.
    let kind = std::env::var("DEP_AX_RUNTIME_LINK_KIND")
        .expect("ax-runtime must report how the Aster C ABI is linked");
    if kind == "static" {
        return;
    }
    let directory = std::env::var("DEP_AX_RUNTIME_LIBRARY_DIR")
        .expect("ax-runtime must report the standalone Aster library directory");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => println!("cargo:rustc-link-arg=-Wl,-rpath,@executable_path"),
        Ok("linux") => println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN"),
        _ => {}
    }
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{directory}");
    }
}
