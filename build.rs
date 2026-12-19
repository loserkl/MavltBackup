use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/security/macos_touchid.m");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let obj_path = out_dir.join("macos_touchid.o");
    let lib_path = out_dir.join("libmacos_touchid.a");

    let status = Command::new("clang")
        .args([
            "-fobjc-arc",
            "-Wall",
            "-Wextra",
            "-O2",
            "-c",
            "src/security/macos_touchid.m",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .expect("failed to execute clang for macos_touchid.m");
    assert!(status.success(), "clang failed compiling macos_touchid.m");

    let ar_status = Command::new("ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to execute ar for libmacos_touchid.a");
    assert!(ar_status.success(), "ar failed creating libmacos_touchid.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=macos_touchid");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Security");
}
