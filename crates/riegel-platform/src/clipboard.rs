//! Putting secrets on the clipboard and taking them off again. Callers own
//! the "clear after N seconds" timer.

use std::time::Duration;

use anyhow::Result;
use zeroize::Zeroizing;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// Copies `value`, kept out of clipboard managers and Windows clipboard history.
pub fn set_secret(value: &str) -> Result<()> {
    let mut cb = arboard::Clipboard::new()?;
    let set = cb.set();
    #[cfg(target_os = "macos")]
    let set = arboard::SetExtApple::exclude_from_history(set);
    #[cfg(windows)]
    let set = arboard::SetExtWindows::exclude_from_cloud(arboard::SetExtWindows::exclude_from_history(set));
    set.text(value.to_owned())?;
    Ok(())
}

/// Copies `value` that is no secret (a file path): stays like any copy.
pub fn set_text(value: &str) -> Result<()> {
    arboard::Clipboard::new()?.set_text(value.to_owned())?;
    Ok(())
}

/// Clears the clipboard only if it still holds text for which `ours` is
/// true, so whatever the user copied since is left alone.
pub fn clear_if(ours: impl FnOnce(&str) -> bool) {
    if let Ok(mut cb) = arboard::Clipboard::new()
        && cb.get_text().is_ok_and(|t| ours(&Zeroizing::new(t)))
    {
        let _ = cb.clear();
    }
}
