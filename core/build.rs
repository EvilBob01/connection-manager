//! Sets the same `lite` and `mobile` cfgs as the app's build.rs.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(lite, mobile)");
    println!("cargo:rerun-if-changed=build.rs");
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let mobile = env("CARGO_CFG_TARGET_OS") == "android"
        || std::env::var_os("CARGO_FEATURE_MOBILE").is_some();
    if mobile {
        println!("cargo:rustc-cfg=mobile");
    }
    if mobile || env("CARGO_CFG_TARGET_ARCH") == "wasm32" {
        println!("cargo:rustc-cfg=lite");
    }
}
