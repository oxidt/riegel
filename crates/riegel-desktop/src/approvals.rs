//! "Approvals…" (macOS): how this Mac approves unlocking the open vault and
//! `riegel run`: Touch ID, whether the Mac login password works too, and the
//! registered YubiKeys. Nothing else is stored: the choice is which of them
//! are set up.

use std::path::Path;

use dioxus::prelude::*;
use riegel_core::{Vault, VaultFile, VaultKey};
use riegel_platform::store::VaultStore;
use riegel_platform::{biometric, yubikey};

use crate::connect_device::blocking;
use crate::ui::{Modal, Toast};
use crate::{Current, Session};

#[component]
pub fn ApprovalsDialog(on_close: EventHandler<()>) -> Element {
    let session: Session = use_context();
    let current: Current = use_context();
    let toast: Toast = use_context();
    let mut state = use_signal(|| keychain(&current.peek().path));
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let (touch_id, password) = state();
    let name = current.read().name.clone();
    let yubikeys = yubikey::registered(&current.read().path);

    // Touch ID on (with or without the Mac password) or off: one Keychain item.
    let mut set = move |on: bool, allow_password: bool| {
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let path = current.peek().path.clone();
        // What was clicked, until it is read back: a failure then unticks the box.
        state.set((on, on && allow_password));
        busy.set(true);
        error.set(None);
        spawn(async move {
            let result = blocking({
                let path = path.clone();
                move || match on {
                    true => store_key(&path, &key, allow_password),
                    false => biometric::remove(&path),
                }
            })
            .await;
            busy.set(false);
            if current.peek().path != path {
                return;
            }
            state.set(keychain(&path));
            match result {
                Ok(()) if !on => toast.ok("Touch ID unlock is off"),
                Ok(()) if allow_password => toast.ok("Touch ID or the Mac password unlocks this vault"),
                Ok(()) => toast.ok("Touch ID unlocks this vault"),
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };

    rsx! {
        Modal { label: "Approvals", on_close: move |_| if !busy() { on_close.call(()) },
            h2 { class: "font-serif text-xl", "Approvals for “{name}”" }
            p { class: "text-sm text-base-content/70",
                "These methods unlock this vault and approve "
                code { class: "font-mono text-xs", "riegel run" }
                "."
            }
            div { class: "card card-border divide-y divide-base-300 text-sm",
                label { class: "flex items-center gap-3 px-4 py-2", title: "Unlock and approve with Touch ID",
                    input { id: "approval-touch-id", r#type: "checkbox", class: "checkbox checkbox-sm",
                        checked: touch_id, disabled: busy(),
                        onchange: move |e| set(e.checked(), false),
                    }
                    "Touch ID"
                }
                if touch_id {
                    div { class: "px-4 py-2",
                        label { class: "flex items-center gap-3",
                            input { id: "approval-password", r#type: "checkbox", class: "checkbox checkbox-sm",
                                checked: password, disabled: busy(),
                                onchange: move |e| set(true, e.checked()),
                            }
                            "Allow Mac password"
                        }
                        p { class: "text-xs text-base-content/60 mt-1",
                            "If Touch ID is unavailable, anyone who knows your Mac password can unlock this vault."
                        }
                    }
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            h3 { class: "font-medium", "YubiKeys" }
            div { class: "card card-border divide-y divide-base-300 text-sm",
                if yubikeys.is_empty() {
                    div { class: "px-4 py-2 text-base-content/60", "None registered" }
                }
                for k in yubikeys {
                    div { key: "{k}", class: "px-4 py-2 truncate", title: "{k}", "{k}" }
                }
            }
            crate::ui::Help { label: "Manage YubiKeys in Terminal",
                pre { class: "font-mono text-xs", "riegel yubikey add <name>\nriegel yubikey remove <name>" }
            }
            div { class: "flex justify-end",
                button { class: "btn", disabled: busy(), onclick: move |_| on_close.call(()), "Close" }
            }
        }
    }
}

/// Saves the session's key for Touch ID, only if it still opens the vault
/// file (checked under the vault lock, so `rotate-key` can't come between).
fn store_key(vault: &Path, key: &VaultKey, allow_password: bool) -> anyhow::Result<()> {
    let _lock = VaultFile::lock(vault)?;
    if Vault::unlock_with_key(&VaultStore::at(vault.to_owned()).load()?, key.clone()).is_err() {
        anyhow::bail!("this vault's key changed since it was unlocked; lock it and unlock it again, then retry");
    }
    biometric::store(vault, key, allow_password)
}

/// Whether the vault has a Touch ID item, and whether it allows the Mac password.
fn keychain(vault: &Path) -> (bool, bool) {
    #[cfg(target_os = "macos")]
    return (biometric::has(vault), biometric::allows_password(vault));
    #[cfg(not(target_os = "macos"))]
    {
        let _ = vault;
        (false, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After `rotate-key` elsewhere the session's key no longer opens the
    /// file: refused before anything reaches the Keychain.
    #[test]
    fn a_stale_session_key_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("v.json"));
        store.create("pw").unwrap();
        let stale: VaultKey = zeroize::Zeroizing::new([7; riegel_core::KEY_LENGTH]);
        let e = store_key(store.path(), &stale, false).unwrap_err();
        assert!(format!("{e:#}").contains("lock it and unlock it again"), "{e:#}");
    }
}
