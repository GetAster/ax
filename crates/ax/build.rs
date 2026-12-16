fn main() {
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
    let target = std::env::var("CARGO_CFG_TARGET_FAMILY").unwrap_or_default();
    if target == "unix" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{directory}");
    }
}
