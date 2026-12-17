use std::path::PathBuf;

use anyhow::Result;

/// `$RIEGEL_VAULT`, else the active vault (see [`crate::vaults`]); by default
/// `~/Library/Application Support/riegel/vault.json` on macOS.
pub fn vault() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("RIEGEL_VAULT") {
        return Ok(p.into());
    }
    Ok(crate::vaults::active()?.path)
}
