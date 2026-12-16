fn main() {
    // With `transfer`, portal-transfer-sdk links the static Portal composite,
    // which also provides the Aster C ABI. Without it, aster-sys links the
    // standalone Aster library dynamically, and dependents set its rpath.
    if std::env::var_os("CARGO_FEATURE_TRANSFER").is_some() {
        println!("cargo::metadata=link_kind=static");
        return;
    }
    let directory = std::env::var("DEP_ASTER_TRANSPORT_FFI_LIB_DIR").expect(
        "aster-sys linked no library: set ASTER_LIBRARY_DIR to the standalone Aster \
         library directory",
    );
    println!("cargo::metadata=library_dir={directory}");
    println!("cargo::metadata=link_kind=dylib");
    match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("macos") => println!("cargo:rustc-link-arg=-Wl,-rpath,@executable_path"),
        Ok("linux") => println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN"),
        _ => {}
    }
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{directory}");
    }
}
