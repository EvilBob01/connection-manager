#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(target_arch = "wasm32")]
fn main() {
    connection_manager::run();
}

#[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Ok(connection_manager::run()?)
}

/// Android loads the library instead; see src/android.rs.
#[cfg(target_os = "android")]
fn main() {}
