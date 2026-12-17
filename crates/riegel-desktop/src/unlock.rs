use std::sync::atomic::{AtomicBool, Ordering};

use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_platform::vaults::{self, VaultRef};
use zeroize::Zeroizing;

use riegel_platform::{biometric, yubikey};

use crate::switcher::VaultSwitcher;
use crate::{Current, Linked, Pending, Session, Stale, links, store};

/// Biometrics auto-prompt only once, at app start — not after every lock.
static AUTO_PROMPTED: AtomicBool = AtomicBool::new(false);

/// An unlocked vault with the vaults it links (opened, stale).
type Unlocked = (Vault, (Vec<(VaultRef, Vault)>, Vec<VaultRef>));

/// Unless `link`: also opens the vaults `vault` links.
fn with_links(link: bool, path: &std::path::Path, vault: anyhow::Result<Vault>) -> anyhow::Result<Unlocked> {
    let vault = vault?;
    let opened = if link {
        Default::default()
    } else {
        links::open(path, &vault)
    };
    Ok((vault, opened))
}

/// Locked screen: Touch ID (auto-prompted once) or master password. Offers
/// vault creation when none exists. With `link`, the same unlock inside a
/// dialog that links the vault: no switcher, no auto-prompt, the vault's own
/// links stay closed. There a vault is created only with `create` (New
/// vault), which also registers it, and a missing file is said so. `busy`
/// tells the dialog while a password check or creation runs. Unlocking
/// here directly makes the vault the opener (see [`vaults::opener`]).
#[component]
pub fn Unlock(
    #[props(default)] link: bool,
    #[props(default)] create: bool,
    #[props(default)] busy: Option<Signal<bool>>,
) -> Element {
    let mut session: Session = use_context();
    let current: Current = use_context();
    let mut linked: Linked = use_context();
    let mut stale: Stale = use_context();
    let pending: Pending = use_context();
    let mut password = use_signal(String::new);
    let mut backup = use_signal(|| None::<std::path::PathBuf>);
    let mut repeat = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let own_busy = use_signal(|| false);
    let mut busy = busy.unwrap_or(own_busy);
    let exists = use_hook(|| store(current).exists());
    let generation = use_hook(|| riegel_platform::lock::Generation::current().ok());
    let mut done = move |result: Result<anyhow::Result<Unlocked>, tokio::task::JoinError>| match result {
        Ok(Ok((vault, (opened, not_opened)))) => {
            if generation.is_none_or(|g| g.changed()) {
                error.set(Some("Riegel locked. Try again.".into()));
                return;
            }
            // Locked meanwhile: the dialog's vault is dropped, never linked.
            if link && !pending.peek().contains(&session) {
                return;
            }
            if !link {
                linked.set(opened);
                stale.set(not_opened);
                // Only a hint for the next unlock screen.
                if let Some(name) = vaults::name_of(&current.peek().path) {
                    let _ = vaults::set_opener(&name);
                }
            }
            session.set(Some(vault));
        }
        Ok(Err(e)) => error.set(Some(format!("{e:#}"))),
        Err(e) => error.set(Some(e.to_string())),
    };
    // Offered only for a vault that has a Touch ID key: without one the
    // button could only answer "not enabled".
    #[cfg(target_os = "macos")]
    let enrolled = use_hook(|| biometric::has(store(current).path()));
    #[cfg(not(target_os = "macos"))]
    let enrolled = true;
    let biometric = biometric::name().filter(|_| enrolled);
    // Shown whenever one is registered; plugging it in later still works.
    let has_yubikey = use_hook(|| {
        !riegel_platform::hardware_unlock_disabled() && !yubikey::registered(store(current).path()).is_empty()
    });
    // Separate from `busy`: waiting for a touch must not block the password field.
    let mut touching = use_signal(|| false);

    let yubikey_unlock = move |_| {
        if touching() {
            return;
        }
        spawn(async move {
            touching.set(true);
            error.set(None);
            done(
                tokio::task::spawn_blocking({
                    let s = store(current);
                    move || with_links(link, s.path(), s.unlock_yubikey())
                })
                .await,
            );
            touching.set(false);
        });
    };

    let biometric_unlock = use_callback(move |_: ()| {
        spawn(async move {
            busy.set(true);
            done(
                tokio::task::spawn_blocking({
                    let s = store(current);
                    move || {
                        // Linking opens only that vault; an unlock here also opens its links.
                        let mut reason = biometric::unlock_reason(s.path());
                        if !link {
                            reason.push_str(" and the vaults linked to it");
                        }
                        with_links(link, s.path(), s.unlock_biometric(&reason))
                    }
                })
                .await,
            );
            busy.set(false);
        });
    });

    use_hook(move || {
        if !link && exists && biometric.is_some() && !AUTO_PROMPTED.swap(true, Ordering::Relaxed) {
            biometric_unlock.call(());
        }
    });

    // Plain callbacks instead of <form onsubmit>: a form submit can reload the
    // desktop webview before the handler runs.
    let submit = use_callback(move |_: ()| {
        if busy() {
            return;
        }
        let pw = Zeroizing::new(password());
        let rep = Zeroizing::new(repeat());
        let source = backup();
        if !exists && source.is_none() && *pw != *rep {
            error.set(Some("Passwords do not match".into()));
            return;
        }
        spawn(async move {
            busy.set(true);
            let store = store(current);
            let name = current.peek().name.clone();
            let result = tokio::task::spawn_blocking(move || {
                if exists {
                    return with_links(link, store.path(), store.unlock_password(&pw));
                }
                let make = || match source {
                    None => store.create(&pw),
                    Some(path) => {
                        let saved = riegel_platform::store::VaultStore::at(path).unlock_password(&pw)?;
                        store.create_with(|| Ok(saved.offline_copy(&pw)?))
                    }
                };
                if link {
                    // New vault while another is open: registered and
                    // created in one step, or neither.
                    let created = vaults::add(&name, store.path()).and_then(|_| {
                        make().inspect_err(|_| {
                            let _ = vaults::remove(&name);
                        })
                    });
                    with_links(link, store.path(), created)
                } else {
                    with_links(link, store.path(), make())
                }
            })
            .await;
            done(result);
            busy.set(false);
        });
    });
    // Debug builds: `RIEGEL_DEV_PASSWORD_FILE` unlocks once at launch.
    #[cfg(debug_assertions)]
    use_hook(move || {
        if !link
            && exists
            && let Some(pw) = crate::dev::take_password()
        {
            password.set(pw.to_string());
            submit.call(());
        }
    });
    let on_enter = move |e: KeyboardEvent| {
        if e.key() == Key::Enter {
            submit.call(());
        }
    };

    // In a dialog a vault is created only for New vault, and only where
    // there is no file yet; a registered vault whose file is missing is said so.
    if link && exists == create {
        let what = if create { "already has a file" } else { "has no file" };
        return rsx! {
            p { role: "alert", class: "alert alert-warning alert-soft text-sm",
                "“{current.read().name}” {what} at {current.read().path.display()}."
            }
        };
    }
    rsx! {
        div { class: if link { "flex flex-col gap-4" } else { "flex flex-col gap-3" },
            if !link {
                div { class: "flex items-center gap-3 mb-1",
                    VaultSwitcher { large: true }
                    span { class: "flex items-center gap-1.5 shrink-0 text-xs font-medium text-base-content/60",
                        if exists {
                            crate::ui::Icon { d: crate::ui::LOCK }
                            "Locked"
                        } else {
                            "New local vault"
                        }
                    }
                }
            }
            if let Some(path) = backup() {
                p { class: "text-sm text-base-content/70 wrap-anywhere",
                    "Restore {path.file_name().unwrap_or_default().to_string_lossy()} as a new vault with the backup password. Sync stays off."
                }
            } else if !exists && !link {
                p { class: "text-sm text-base-content/70",
                    "Keep your master password safe. Riegel can’t reset it. Logins stay on this device until you enable sync."
                }
            }
            if exists && let Some(name) = biometric {
                button { class: "btn btn-primary btn-block", disabled: busy(),
                    onclick: move |_| biometric_unlock.call(()),
                    "Unlock with {name}"
                }
            }
            if exists && has_yubikey {
                button {
                    class: if biometric.is_some() { "btn btn-block" } else { "btn btn-primary btn-block" },
                    disabled: touching(),
                    onclick: yubikey_unlock,
                    if touching() { "Touch your YubiKey…" } else { "Unlock with YubiKey" }
                }
            }
            if exists && (biometric.is_some() || has_yubikey) {
                div { class: "divider text-xs text-base-content/50 my-0", "or" }
            }
            fieldset { class: "fieldset gap-2", class: if !link { "py-0" },
                input {
                    class: "input w-full",
                    r#type: "password",
                    placeholder: if exists { "Master password" } else if backup.read().is_some() { "Backup password" } else { "New master password" },
                    autofocus: true,
                    // `autofocus` only fires on page load, not after locking.
                    onmounted: move |e| async move {
                        if biometric.is_none() {
                            let _ = e.set_focus(true).await;
                        }
                    },
                    value: password(),
                    oninput: move |e| password.set(e.value()),
                    onkeydown: on_enter,
                }
                if !exists && backup.read().is_none() {
                    input {
                        class: "input w-full",
                        r#type: "password",
                        placeholder: "Repeat",
                        value: repeat(),
                        oninput: move |e| repeat.set(e.value()),
                        onkeydown: on_enter,
                    }
                }
            }
            button {
                class: if exists && (biometric.is_some() || has_yubikey) { "btn btn-block" } else { "btn btn-primary btn-block" },
                disabled: busy(),
                onclick: move |_| submit.call(()),
                if busy() {
                    span { class: "loading loading-spinner loading-sm" }
                } else if exists {
                    "Unlock"
                } else if backup.read().is_some() {
                    "Restore vault"
                } else {
                    "Create vault"
                }
            }
            if !exists {
                button { class: "btn btn-ghost btn-sm", disabled: busy(),
                    onclick: move |_| async move {
                        if backup.peek().is_some() {
                            backup.set(None);
                        } else if let Some(file) = rfd::AsyncFileDialog::new()
                            .add_filter("Riegel backup", &["riegel"]).pick_file().await
                        {
                            backup.set(Some(file.path().to_owned()));
                        } else { return; }
                        password.set(String::new());
                        repeat.set(String::new());
                        error.set(None);
                    },
                    if backup.read().is_some() { "Create an empty vault instead" } else { "Restore from backup…" }
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm wrap-anywhere", "{e}" }
            }
        }
    }
}
