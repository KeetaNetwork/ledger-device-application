//! Build script for Keeta Ledger app
//!
//! This script is used by cargo-ledger to configure device-specific settings.

fn main() {
    // Re-run if build script changes
    println!("cargo:rerun-if-changed=build.rs");

    // Device-specific configurations are handled by cargo-ledger
    // This is a placeholder for any custom build logic

    // Set linker flags for embedded target
    #[cfg(target_os = "nanosplus")]
    println!("cargo:rustc-cfg=device_nano_sp");

    #[cfg(target_os = "nanox")]
    println!("cargo:rustc-cfg=device_nano_x");

    #[cfg(target_os = "stax")]
    println!("cargo:rustc-cfg=device_stax");

    #[cfg(target_os = "flex")]
    println!("cargo:rustc-cfg=device_flex");
}
