use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn mac_arch() -> &'static str {
    match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "x86_64",
        "aarch64" => "arm64",
        other => panic!("unsupported macOS target: {other}"),
    }
}

// Build a bundle with a stable system notification identity. Ship the signed
// contents inside the single executable, without requiring Xcode at runtime.
fn build_notification_app(out: &Path) {
    for file in ["macos_notifications.m", "Info.plist", "MavltBackup.icns"] {
        println!("cargo:rerun-if-changed=src/notify/{file}");
    }
    let app = out.join("MavltBackup.app");
    if app.exists() {
        let _ = fs::remove_dir_all(&app);
    }
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Resources")).unwrap();
    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".into());
    let plist_raw = fs::read_to_string("src/notify/Info.plist").unwrap();
    let plist_rendered = plist_raw.replace(
        "<key>CFBundleShortVersionString</key>\n\t<string>1.0</string>",
        &format!("<key>CFBundleShortVersionString</key>\n\t<string>{pkg_version}</string>"),
    );
    fs::write(contents.join("Info.plist"), plist_rendered).unwrap();
    fs::copy(
        "src/notify/MavltBackup.icns",
        contents.join("Resources/MavltBackup.icns"),
    )
    .unwrap();
    let status = Command::new("clang")
        .args([
            "-arch",
            mac_arch(),
            "-fobjc-arc",
            "-fblocks",
            "-fstack-protector-strong",
            "-Os",
            "-Wall",
            "-mmacosx-version-min=10.14",
            "-framework",
            "AppKit",
            "-framework",
            "UserNotifications",
            "src/notify/macos_notifications.m",
            "-o",
        ])
        .arg(contents.join("MacOS/MavltBackup"))
        .status()
        .expect("failed to build notification app");
    assert!(status.success(), "notification app compilation failed");
    let signed = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--timestamp=none"])
        .arg(app)
        .status()
        .expect("failed to sign notification app");
    assert!(signed.success(), "notification app signature failed");
}

fn main() {
    println!("cargo:rerun-if-changed=src/security/macos_session_lock.m");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    build_notification_app(&out_dir);
    let obj_path = out_dir.join("macos_session_lock.o");
    let lib_path = out_dir.join("libmacos_session_lock.a");

    let status = Command::new("clang")
        .args([
            "-arch",
            mac_arch(),
            "-fobjc-arc",
            "-fstack-protector-strong",
            "-Wall",
            "-Wextra",
            "-O2",
            "-c",
            "src/security/macos_session_lock.m",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .expect("failed to execute clang for macos_session_lock.m");
    assert!(
        status.success(),
        "clang failed compiling macos_session_lock.m"
    );

    let ar_status = Command::new("ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to execute ar for libmacos_session_lock.a");
    assert!(
        ar_status.success(),
        "ar failed creating libmacos_session_lock.a"
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=macos_session_lock");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=AppKit");
}
