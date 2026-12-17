//! OS integration shared by the CLI/host, the desktop UI and the iPhone app:
//! where the vault lives, reading/writing it, the biometric keystore
//! (Touch ID / Windows Hello) and S3 sync.
//!
//! On iOS only the vault, registry and sync parts are built; the app does
//! Face ID and the pasteboard in Swift.

#[cfg(not(target_os = "ios"))]
pub mod approval;
#[cfg(not(target_os = "ios"))]
pub mod biometric;
#[cfg(not(target_os = "ios"))]
pub mod clipboard;
#[cfg(not(target_os = "ios"))]
pub mod install;
#[cfg(not(target_os = "ios"))]
pub mod lock;
pub mod pairing;
pub mod paths;
#[cfg(not(target_os = "ios"))]
pub mod qr;
pub mod store;
pub mod sync;
#[cfg(test)]
mod testing;
pub mod vaults;
#[cfg(not(target_os = "ios"))]
pub mod yubikey;

/// Debug builds only: `RIEGEL_DEV_NO_HARDWARE=1` turns Touch ID / Windows
/// Hello and YubiKeys off entirely (no Keychain or FIDO access), for runs
/// against throwaway vaults. Release builds don't read it: always `false`.
#[cfg(debug_assertions)]
pub fn hardware_unlock_disabled() -> bool {
    std::env::var_os("RIEGEL_DEV_NO_HARDWARE").is_some_and(|v| !v.is_empty() && v != "0")
}

#[cfg(not(debug_assertions))]
pub const fn hardware_unlock_disabled() -> bool {
    false
}
