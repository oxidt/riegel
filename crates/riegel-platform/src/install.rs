//! Registers this binary as the native messaging host for Chromium browsers.

use std::path::PathBuf;

#[cfg(any(target_os = "macos", windows))]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(target_os = "macos", windows))]
use serde_json::json;

pub const HOST_NAME: &str = "com.oxidt.riegel";
/// Production builds use the ID assigned by the Chrome Web Store. The
/// unpacked extension gets its stable ID from `extension/static/manifest.json`.
pub const EXTENSION_ID: &str = match option_env!("RIEGEL_STORE_ID") {
    Some(id) => id,
    None => "dfmemlolfhlgpnibineoehdajbbfdjgj",
};

/// Per-browser user data dirs (relative to `~/Library/Application Support`).
#[cfg(target_os = "macos")]
const BROWSERS: &[&str] = &[
    "Google/Chrome",
    "Google/Chrome Beta",
    "Google/Chrome Canary",
    "Chromium",
    "BraveSoftware/Brave-Browser",
    "Microsoft Edge",
    "Arc/User Data",
    "Vivaldi",
];

#[cfg(any(target_os = "macos", windows))]
fn manifest(extension_id: &str) -> Result<Vec<u8>> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(serde_json::to_vec_pretty(&json!({
        "name": HOST_NAME,
        "description": "Riegel password manager",
        // canonicalize() yields a `\\?\` verbatim path on Windows; Chrome wants a plain one.
        "path": exe.to_string_lossy().trim_start_matches(r"\\?\"),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    }))?)
}

/// Writes the host manifest into every installed browser. Returns the paths written.
#[cfg(target_os = "macos")]
pub fn install(extension_id: &str) -> Result<Vec<PathBuf>> {
    let manifest = manifest(extension_id)?;

    let support = dirs::data_dir().context("no Application Support dir")?;
    let mut written = Vec::new();
    for browser in BROWSERS {
        let base = support.join(browser);
        if !base.exists() {
            continue;
        }
        let dir = base.join("NativeMessagingHosts");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{HOST_NAME}.json"));
        std::fs::write(&path, &manifest)?;
        written.push(path);
    }
    Ok(written)
}

/// Per-browser registry keys under HKCU that point at the manifest file.
#[cfg(windows)]
const BROWSERS: &[&str] = &[
    r"Software\Google\Chrome",
    r"Software\Chromium",
    r"Software\Microsoft\Edge",
    r"Software\BraveSoftware\Brave-Browser",
];

/// Writes one manifest file and registers it for every browser key. Returns
/// the manifest path and the registry keys written.
#[cfg(windows)]
pub fn install(extension_id: &str) -> Result<Vec<PathBuf>> {
    let path = dirs::data_local_dir()
        .context("no local app data dir")?
        .join("riegel")
        .join(format!("{HOST_NAME}.json"));
    std::fs::create_dir_all(path.parent().expect("has parent"))?;
    std::fs::write(&path, manifest(extension_id)?)?;

    let mut written = vec![path.clone()];
    for browser in BROWSERS {
        let key = format!(r"{browser}\NativeMessagingHosts\{HOST_NAME}");
        windows_registry::CURRENT_USER
            .create(&key)?
            .set_string("", path.to_string_lossy())?;
        written.push(PathBuf::from(format!(r"HKCU\{key}")));
    }
    Ok(written)
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn install(_extension_id: &str) -> Result<Vec<PathBuf>> {
    anyhow::bail!("host install is not implemented for this platform")
}
