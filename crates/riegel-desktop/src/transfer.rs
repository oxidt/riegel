use std::path::Path;

use anyhow::{Context, Result, ensure};
use dioxus::prelude::*;
use riegel_core::{LoginImport, Vault, VaultKey};
use riegel_platform::store::VaultStore;
use zeroize::Zeroizing;

use crate::connect_device::blocking;
use crate::sync::SyncTrigger;
use crate::ui::{Help, Modal, Toast};
use crate::{Current, Session, refresh, store};

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Import,
    Backup,
    Export,
}

/// Require the master password even if this session opened through a link.
/// Publish only a complete file and never replace a vault or a prior backup.
fn write_copy(store: VaultStore, key: VaultKey, path: &Path, pw: &str, plaintext: bool) -> Result<String> {
    let v = store.unlock_password(pw)?;
    ensure!(v.key() == &key, "Vault changed. Unlock it again.");
    let dir = path.parent().context("Choose a destination folder.")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    let message = if plaintext {
        let n = v.export_logins(&mut tmp)?;
        format!("Exported {n} logins to plaintext CSV")
    } else {
        let file = v.offline_copy(pw)?.to_file()?;
        serde_json::to_writer(&mut tmp, &file)?;
        "Encrypted backup saved".to_owned()
    };
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .map_err(|e| e.error)
        .context("Choose a new file name")?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(message)
}

#[component]
pub fn TransferDialog(on_close: EventHandler<()>) -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let trigger: SyncTrigger = use_context();
    let toast: Toast = use_context();
    let mut action = use_signal(|| Action::Import);
    let mut preview = use_signal(|| None::<LoginImport>);
    let mut password = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let name = current.read().name.clone();

    let pick = move |_| async move {
        busy.set(true);
        error.set(None);
        if let Some(file) = rfd::AsyncFileDialog::new()
            .add_filter("Login CSV or Enpass JSON", &["csv", "json"])
            .pick_file()
            .await
        {
            // A failed second selection must never leave the first file importable.
            preview.set(None);
            let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
                return;
            };
            let store = store(current);
            let result = blocking(move || {
                let vault = Vault::unlock_with_key(&store.load()?, key)?;
                let input = std::fs::File::open(file.path())?;
                Ok(LoginImport::read(input, &vault)?)
            })
            .await;
            match result {
                Ok(plan) => preview.set(Some(plan)),
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        }
        busy.set(false);
    };

    let import = move |_| async move {
        let Some(plan) = preview.write().take() else { return };
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        busy.set(true);
        let expected = key.clone();
        let result = blocking(move || {
            let mut vault = Vault::unlock_with_key(&store.load()?, key)?;
            let n = store.modify(&mut vault, |v| Ok(plan.apply(v)?))?;
            Ok((vault, n))
        })
        .await;
        busy.set(false);
        match result {
            Ok((vault, n)) => {
                if refresh(session, &expected, vault) {
                    trigger.request();
                    toast.ok(format!("Imported {n} logins"));
                    on_close.call(());
                }
            }
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    let save = move |_| async move {
        let plaintext = action() == Action::Export;
        let (filename, ext) = if plaintext {
            ("logins.csv", "csv")
        } else {
            ("backup.riegel", "riegel")
        };
        busy.set(true);
        error.set(None);
        if let Some(file) = rfd::AsyncFileDialog::new()
            .set_file_name(filename)
            .add_filter(filename, &[ext])
            .save_file()
            .await
        {
            let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
                return;
            };
            let store = store(current);
            let pw = Zeroizing::new(std::mem::take(&mut *password.write()));
            match blocking(move || write_copy(store, key, file.path(), &pw, plaintext)).await {
                Ok(msg) => {
                    toast.ok(msg);
                    on_close.call(());
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        }
        busy.set(false);
    };

    rsx! {
        Modal { label: "Vault data · {name}", wide: true, on_close: move |_| if !busy() { on_close.call(()) },
            h2 { class: "font-serif text-xl", "Vault data · {name}" }
            div { class: "flex gap-2",
                for (choice, label) in [(Action::Import, "Import"), (Action::Backup, "Back up"), (Action::Export, "Export CSV")] {
                    button {
                        class: if action() == choice { "btn btn-sm btn-active" } else { "btn btn-sm btn-ghost" },
                        "aria-pressed": action() == choice, disabled: busy(),
                        onclick: move |_| {
                            action.set(choice);
                            preview.set(None);
                            password.set(String::new());
                            error.set(None);
                        },
                        "{label}"
                    }
                }
            }
            if action() == Action::Import {
                p { class: "text-sm", "Use Enpass JSON or a CSV from 1Password, Bitwarden or Apple Passwords." }
                p { class: "text-sm text-base-content/70", "Delete the unencrypted file after checking the import." }
                Help { label: "Which fields are imported?",
                    "Names, usernames, passwords, notes, one-time codes and the first website. Logins match only that exact host."
                }
                if let Some(plan) = preview.read().as_ref() {
                    div { class: "card card-border p-4 gap-2 text-sm",
                        strong { "{plan.count()} ready to import" }
                        p { "Existing logins won’t change." }
                        if plan.duplicates > 0 || plan.skipped > 0 {
                            p { "{plan.duplicates} duplicates skipped · {plan.skipped} other items skipped" }
                        }
                        if plan.skipped > 0 {
                            Help { label: "Why were items skipped?",
                                "Check for archived or deleted items, unsupported types, missing fields, multiple Bitwarden URLs or invalid one-time codes."
                            }
                        }
                    }
                }
            } else {
                if action() == Action::Backup {
                    p { class: "text-sm", "Your current master password protects this backup. It includes passkeys, history and deleted entries." }
                } else {
                    p { role: "alert", class: "alert alert-warning alert-soft text-sm",
                        "Anyone with this CSV can read passwords, notes and one-time code secrets. Avoid spreadsheets. Delete it after migration."
                    }
                }
                input { class: "input w-full", r#type: "password", placeholder: "Master password", value: password(),
                    disabled: busy(), oninput: move |e| password.set(e.value()) }
                if action() == Action::Backup {
                    div { class: "flex flex-col gap-2",
                        Help { label: "How to restore",
                            "Lock Riegel. Choose New vault… → Restore from backup… in the vault switcher. Use the master password from the day of the backup."
                        }
                        Help { label: "What’s excluded?",
                            "Sync settings and links to other vaults. Back up each vault separately."
                        }
                    }
                } else {
                    Help { label: "What’s in the CSV?",
                        "Only current logins with a password or one-time code. Use an encrypted backup to keep passkeys, matching rules and history."
                    }
                }
            }
            if let Some(e) = error() {
                p { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            div { class: "flex flex-wrap justify-end gap-2",
                button { class: "btn btn-ghost", disabled: busy(), onclick: move |_| on_close.call(()),
                    if busy() { span { class: "loading loading-spinner loading-sm" } } else { "Cancel" }
                }
                if action() == Action::Import {
                    button { class: "btn", disabled: busy(), onclick: pick, "Choose CSV or JSON…" }
                    if let Some(plan) = preview.read().as_ref() {
                        button { class: "btn btn-primary", disabled: busy() || plan.count() == 0, onclick: import, "Import logins" }
                    }
                } else {
                    button { class: "btn btn-primary", disabled: busy() || password.read().is_empty(), onclick: save,
                        if action() == Action::Backup { "Save encrypted backup…" } else { "Export plaintext CSV…" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_require_reauthentication_and_never_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let store = || VaultStore::at(dir.path().join("vault.json"));
        let mut v = store().create("demo").unwrap();
        let key = v.key().clone();
        let input = "Title,URL,Username,Password\nExample,https://example.org,alice,demo-pass\n";
        let plan = LoginImport::read(input.as_bytes(), &v).unwrap();
        store().modify(&mut v, |v| Ok(plan.apply(v)?)).unwrap();

        let backup = dir.path().join("vault.riegel");
        let csv = dir.path().join("export.csv");
        assert!(write_copy(store(), key.clone(), &csv, "wrong", true).is_err());
        assert!(!csv.exists());
        write_copy(store(), key.clone(), &backup, "demo", false).unwrap();
        let first = std::fs::read(&backup).unwrap();
        assert!(!String::from_utf8_lossy(&first).contains("demo-pass"));
        assert!(write_copy(store(), key.clone(), &backup, "demo", true).is_err());
        assert_eq!(std::fs::read(&backup).unwrap(), first);
        let saved = VaultStore::at(backup).unlock_password("demo").unwrap();
        let restored = VaultStore::at(dir.path().join("restored.json"));
        restored.create_with(|| Ok(saved.offline_copy("demo")?)).unwrap();
        assert_eq!(restored.unlock_password("demo").unwrap().entries(), v.entries());

        write_copy(store(), key, &csv, "demo", true).unwrap();
        assert!(std::fs::read_to_string(&csv).unwrap().contains("demo-pass"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(csv).unwrap().permissions().mode() & 0o077, 0);
        }
    }
}
