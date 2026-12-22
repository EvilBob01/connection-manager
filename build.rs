//! Embeds the app icon and version details in the Windows .exe, so Explorer,
//! the taskbar and shortcuts show it. Does nothing for other targets.

fn main() {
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
