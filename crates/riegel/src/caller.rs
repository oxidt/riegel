//! Who launched the native host? Browsers start it directly, so its parent
//! process must be a browser signed by a known vendor. This stops other local
//! programs from running the signed `riegel` binary in host mode and using it as a
//! Touch ID deputy (they could otherwise pass the `chrome-extension://` arg).

use anyhow::Result;

/// Team IDs of browsers allowed to talk to the host (`codesign -dv <app>`).
#[cfg(target_os = "macos")]
const BROWSER_TEAMS: &[(&str, &str)] = &[
    ("Google Chrome", "EQHXZ8M8AV"),
    ("Brave", "KL8N8XSYF4"),
    ("Microsoft Edge", "UBF8T346G9"),
];

#[cfg(target_os = "macos")]
pub fn verify_parent() -> Result<()> {
    check_pid(std::os::unix::process::parent_id() as i32)
}

#[cfg(target_os = "macos")]
pub fn check_pid(pid: i32) -> Result<()> {
    use anyhow::Context;
    use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement};

    let teams = BROWSER_TEAMS
        .iter()
        .map(|(_, team)| format!("certificate leaf[subject.OU] = \"{team}\""))
        .collect::<Vec<_>>()
        .join(" or ");
    let requirement: SecRequirement = format!("anchor apple generic and ({teams})").parse()?;

    let mut attrs = GuestAttributes::new();
    attrs.set_pid(pid);
    let code = SecCode::copy_guest_with_attribues(None, &attrs, Flags::NONE)
        .with_context(|| format!("cannot inspect caller pid {pid}"))?;
    code.check_validity(Flags::NONE, &requirement)
        .with_context(|| format!("caller pid {pid} is not a supported, validly signed browser"))
}

/// Not implemented yet on other platforms, so every caller is refused:
/// accepting any would make the host a Windows Hello deputy.
#[cfg(not(target_os = "macos"))]
pub fn verify_parent() -> Result<()> {
    anyhow::bail!("caller verification is not implemented on this platform yet")
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsigned_or_foreign_caller() {
        // The test runner's parent (cargo) isn't a browser.
        assert!(verify_parent().is_err());
    }

    /// `RIEGEL_TEST_BROWSER_PID=$(pgrep -x 'Brave Browser') cargo test -- --ignored`
    #[test]
    #[ignore]
    fn accepts_running_browser() {
        let pid = std::env::var("RIEGEL_TEST_BROWSER_PID").unwrap().parse().unwrap();
        check_pid(pid).unwrap();
    }
}
