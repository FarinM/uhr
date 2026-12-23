//! Builds the library uhr has dyld load into the programs it launches on
//! macOS, with the C compiler that builds for the target.

use std::env;
use std::path::PathBuf;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let source = "src/preload.c";
    println!("cargo::rerun-if-changed={source}");
    println!("cargo::rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"))
        .join("libuhr_preload.dylib");
    let compiler = cc::Build::new().opt_level(2).get_compiler();
    let mut cmd = compiler.to_command();
    // cc defaults to the host SDK version when MACOSX_DEPLOYMENT_TARGET is
    // unset; match rustc's default so the embedded dylib loads on older macOS.
    if env::var_os("MACOSX_DEPLOYMENT_TARGET").is_none() {
        let min = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("aarch64") => "11.0",
            _ => "10.12",
        };
        cmd.arg(format!("-mmacosx-version-min={min}"));
    }
    let status = cmd
        .args([
            "-shared",
            "-Wall",
            "-Werror",
            "-install_name",
            "@rpath/libuhr_preload.dylib",
            "-o",
        ])
        .arg(&out)
        .arg(source)
        .status()
        .expect("running the C compiler for the preload library");
    assert!(status.success(), "building the preload library failed");
}
