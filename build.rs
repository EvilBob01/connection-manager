//! Sets two cfgs and, for Windows, embeds the icon.
//!
//! - `lite`: no local programs, only the built-in SSH and Telnet clients (the
//!   browser and Android builds).
//! - `mobile`: the phone layout (Android). The `mobile` feature turns both on
//!   for a desktop build, to try the Android version without a phone.
//!
//! The icon part embeds the app icon and version details in the Windows .exe, so Explorer,
//! the taskbar and shortcuts show it. Does nothing for other targets.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(lite, mobile)");
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let mobile = env("CARGO_CFG_TARGET_OS") == "android"
        || std::env::var_os("CARGO_FEATURE_MOBILE").is_some();
    if mobile {
        println!("cargo:rustc-cfg=mobile");
    }
    if mobile || env("CARGO_CFG_TARGET_ARCH") == "wasm32" {
        println!("cargo:rustc-cfg=lite");
    }
    println!("cargo:rerun-if-changed=packaging/connection-manager.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("packaging/connection-manager.ico")
        .set("FileDescription", "Connection Manager")
        .set("ProductName", "Connection Manager")
        .set("LegalCopyright", "MIT licence, EvilBob01 and contributors");
    // Cross-checking the Windows build from Linux without a resource
    // compiler should still work, just without the icon.
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed the Windows icon: {e}");
    }
}
