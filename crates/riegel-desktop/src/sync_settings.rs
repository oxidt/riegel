//! The open vault's sync settings (never the secret) and "Turn off sync",
//! which is `riegel_platform::sync::disable` (waits for a running sync).

use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_platform::sync;

use crate::ui::{Modal, Toast};
use crate::vault_view::Dialogs;
use crate::{Current, Session, store};

#[component]
pub fn SyncSettings() -> Element {
    let session: Session = use_context();
    let current: Current = use_context();
    let mut dialogs: Dialogs = use_context();
    let toast: Toast = use_context();
    let mut confirming = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut close = move || {
        if !busy() {
            dialogs.set(None);
        }
    };
    let name = current.read().name.clone();
    let (config, vault_id) = {
        let guard = session.read();
        let Some(v) = guard.as_ref() else { return rsx! {} };
        (v.sync_config().cloned(), v.vault_id())
    };
    let Some(config) = config else {
        return rsx! {};
    };

    let turn_off = move |_| {
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        let path = current.peek().path.clone();
        busy.set(true);
        error.set(None);
        let expected = key.clone();
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || -> anyhow::Result<Vault> {
                let mut vault = Vault::unlock_with_key(&store.load()?, key)?;
                sync::disable(&store, &mut vault)?;
                Ok(vault)
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
            busy.set(false);
            if current.peek().path != path {
                return;
            }
            match result {
                Ok(vault) => {
                    if crate::refresh(session, &expected, vault) {
                        dialogs.set(None);
                        toast.ok("Sync is off");
                    }
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };

    if confirming() {
        return rsx! {
            Modal { label: "Turn off sync", on_close: move |_| if !busy() { confirming.set(false) },
                h2 { class: "font-serif text-xl", "Turn off sync for “{name}”?" }
                p { class: "text-sm text-base-content/70",
                    "This Mac keeps the vault but forgets its sync keys and bucket settings. Other devices keep syncing. "
                    "Use one of them to reconnect this Mac or remove it from the device list."
                }
                if let Some(e) = error() {
                    div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
                }
                div { class: "flex justify-end gap-2",
                    button { class: "btn", disabled: busy(), onclick: move |_| confirming.set(false), "Cancel" }
                    button { class: "btn btn-error", disabled: busy(), onclick: turn_off,
                        if busy() {
                            span { class: "loading loading-spinner loading-sm" }
                            "Waiting for the sync…"
                        } else {
                            "Turn off sync"
                        }
                    }
                }
            }
        };
    }

    let prefix = if config.prefix.is_empty() {
        "—".to_string()
    } else {
        config.prefix.clone()
    };
    let rows = [
        ("Endpoint", config.endpoint.clone()),
        ("Region", config.region.clone()),
        ("Bucket", config.bucket.clone()),
        ("Prefix", prefix),
        ("Access key ID", config.access_key_id.clone()),
        ("Vault ID", vault_id.to_string()),
    ];
    rsx! {
        Modal { label: "Sync settings", on_close: move |_| close(),
            h2 { class: "font-serif text-xl", "Sync settings for “{name}”" }
            div { class: "card card-border divide-y divide-base-300 text-sm",
                for (label, value) in rows {
                    div { key: "{label}", class: "flex gap-3 px-4 py-2",
                        span { class: "w-28 shrink-0 text-base-content/60", "{label}" }
                        span { class: "min-w-0 break-all font-mono text-xs leading-5", "{value}" }
                    }
                }
            }
            p { class: "text-xs text-base-content/60",
                "The vault keeps your secret access key encrypted."
            }
            h3 { class: "font-medium", "Devices" }
            crate::devices::DevicesSection {}
            div { class: "flex justify-between gap-2",
                button { class: "btn btn-ghost text-error", onclick: move |_| confirming.set(true), "Turn off sync…" }
                button {
                    class: "btn",
                    onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                    onclick: move |_| close(),
                    "Close"
                }
            }
        }
    }
}
