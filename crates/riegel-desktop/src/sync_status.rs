//! What the vault view shows about sync: a status line in the sidebar (a click
//! syncs now), a details dialog for a failure, and a lasting banner when this
//! Mac was removed, must pair again or the synced copy is damaged.

use dioxus::prelude::*;
use riegel_platform::sync::Problem;

use crate::Session;
use crate::sync::{SyncState, SyncStatus, SyncTrigger, clock};
use crate::ui::{ALERT, GENERATE, Icon, Modal};
use crate::vault_view::{Dialog, Dialogs};

/// Sidebar line above the footer; only when sync is set up.
#[component]
pub fn StatusLine() -> Element {
    let session: Session = use_context();
    let status: SyncStatus = use_context();
    let trigger: SyncTrigger = use_context();
    let mut dialogs: Dialogs = use_context();
    if !session.read().as_ref().is_some_and(|v| v.sync_config().is_some()) {
        return rsx! {};
    }
    if session.read().as_ref().is_some_and(|v| !v.notices().is_empty()) {
        return rsx! { crate::history::NoticeLine {} };
    }
    let state = (status.state)();
    let syncing = matches!(state, SyncState::Syncing { .. });
    let (dot, text) = match &state {
        SyncState::NotYet => ("status", "Not synced yet".to_string()),
        SyncState::Syncing { .. } => ("", "Syncing…".to_string()),
        SyncState::Synced { at } => ("status status-success", format!("Synced at {}", clock(*at))),
        SyncState::Failed { problem, .. } => (
            if *problem == Problem::Unreachable {
                "status status-warning"
            } else {
                "status status-error"
            },
            short(*problem).to_string(),
        ),
    };
    let failed = matches!(state, SyncState::Failed { .. });
    // One control: click to sync now, or to see what went wrong.
    rsx! {
        button {
            id: "sync-status",
            class: "flex items-center gap-1 w-full px-3 py-1.5 border-t border-base-300 text-xs text-base-content/70 text-left hover:bg-base-200 focus-visible:bg-base-200 outline-none",
            title: if failed { "Show what went wrong" } else { "Sync now" },
            disabled: syncing,
            onclick: move |_| if failed { dialogs.set(Some(Dialog::SyncDetails)) } else { trigger.request() },
            if syncing {
                span { class: "loading loading-spinner loading-xs" }
            } else {
                span { class: dot }
            }
            span { class: if failed { "truncate ml-1 flex-1 min-w-0 underline-offset-2 hover:underline" } else { "truncate ml-1 flex-1 min-w-0" }, "{text}" }
            if !syncing && !failed {
                Icon { d: GENERATE }
            }
        }
    }
}

/// The status line's words for a failure: one short phrase.
fn short(problem: Problem) -> &'static str {
    match problem {
        Problem::Unreachable => "Offline",
        Problem::CannotOpen | Problem::Removed => "Can't open copy",
        Problem::NeedsPairing => "Pair again",
        Problem::RemoteDamaged | Problem::Rollback => "Copy damaged",
        Problem::RemoteMissing => "Copy missing",
        Problem::RemoteTooLarge => "Copy too large",
        Problem::NewerVersion => "Update needed",
        Problem::AccessDenied => "Access denied",
        Problem::NoSuchBucket => "No such bucket",
        _ => "Sync failed",
    }
}

/// A lasting notice above the entry, for failures that don't go away by
/// themselves and need the user to act or to know. Network trouble is
/// only in the status line.
#[component]
pub fn Banner() -> Element {
    let status: SyncStatus = use_context();
    let session: Session = use_context();
    let current: crate::Current = use_context();
    let SyncState::Failed { problem, .. } = (status.state)() else {
        return rsx! {};
    };
    if !session.read().as_ref().is_some_and(|v| v.sync_config().is_some()) {
        return rsx! {};
    }
    let name = current.read().name.clone();
    let (class, title, body) = match problem {
        Problem::CannotOpen | Problem::Removed => (
            "alert alert-warning alert-soft",
            if problem == Problem::Removed {
                "This Mac was removed from sync".to_string()
            } else {
                "This Mac can't open the synced copy".to_string()
            },
            rsx! {
                "Nothing was uploaded. You can still use “{name}” here. "
                "To reconnect, choose Connect a device on another device. On this Mac, run "
                code { class: "font-mono text-xs", "riegel sync join" }
                " in a new vault."
            },
        ),
        Problem::NeedsPairing => (
            "alert alert-warning alert-soft",
            "Pair this Mac again".to_string(),
            rsx! {
                "“{name}” now uses per-device keys. Choose Connect a device on an up-to-date device, then run "
                code { class: "font-mono text-xs", "riegel sync join" }
                " in a new vault on this Mac. Your local entries stay here."
            },
        ),
        Problem::RemoteDamaged | Problem::Rollback | Problem::RemoteMissing | Problem::RemoteTooLarge => (
            "alert alert-warning alert-soft",
            "The synced copy is damaged".to_string(),
            rsx! {
                "Keep “{name}” on this Mac. It may be the only good copy. "
                "Nothing was uploaded. Repair replaces the synced copy with this one."
            },
        ),
        Problem::NewerVersion => (
            "alert alert-warning alert-soft",
            "Update Riegel on this Mac".to_string(),
            rsx! {
                "A newer version of Riegel synced “{name}”. Your local copy hasn’t changed."
            },
        ),
        _ => return rsx! {},
    };
    let mut dialogs: crate::vault_view::Dialogs = use_context();
    let session_for_off = session;
    let repairable = matches!(
        problem,
        Problem::RemoteDamaged | Problem::Rollback | Problem::RemoteMissing | Problem::RemoteTooLarge
    );
    let removed = matches!(problem, Problem::CannotOpen | Problem::Removed);
    let turn_off = move |_| {
        let Some(key) = session_for_off.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = crate::store(current);
        let expected = key.clone();
        spawn(async move {
            let result = crate::connect_device::blocking(move || {
                let mut vault = riegel_core::Vault::unlock_with_key(&store.load()?, key)?;
                riegel_platform::sync::disable(&store, &mut vault)?;
                Ok(vault)
            })
            .await;
            if let Ok(vault) = result {
                crate::refresh(session_for_off, &expected, vault);
            }
        });
    };
    rsx! {
        div { role: "alert", class: "{class} rounded-none border-x-0 border-t-0 text-sm items-start",
            Icon { d: ALERT }
            div {
                p { class: "font-medium", "{title}" }
                p { class: "mt-0.5 opacity-90", {body} }
                if repairable {
                    button { id: "banner-repair", class: "btn btn-sm mt-2", onclick: move |_| dialogs.set(Some(crate::vault_view::Dialog::Repair)), "Repair…" }
                }
                if removed {
                    button { id: "banner-sync-off", class: "btn btn-sm mt-2", onclick: turn_off, "Turn sync off here" }
                }
            }
        }
    }
}

/// Details of the last failure.
#[component]
pub fn Details() -> Element {
    let status: SyncStatus = use_context();
    let trigger: SyncTrigger = use_context();
    let mut dialogs: Dialogs = use_context();
    let mut close = move || dialogs.set(None);
    let state = (status.state)();
    let SyncState::Failed { problem, detail, last } = &state else {
        // It synced meanwhile.
        return rsx! {
            Modal { label: "Sync", on_close: move |_| close(),
                h2 { class: "font-serif text-xl", "Sync" }
                p { class: "text-sm", if matches!(state, SyncState::Syncing { .. }) { "Syncing…" } else { "The last sync worked." } }
                div { class: "flex justify-end", button { class: "btn", onclick: move |_| close(), "Close" } }
            }
        };
    };
    let last = last.map_or("Not synced since this vault was unlocked.".to_string(), |t| {
        format!("Last synced at {}.", clock(t))
    });
    let advice = match problem {
        Problem::Unreachable => {
            "Changes are saved on this Mac. When you’re online, choose Sync now or edit an entry to retry."
        }
        Problem::AccessDenied | Problem::NoSuchBucket | Problem::WrongEndpoint => {
            "Changes are saved on this Mac. If the bucket settings changed, turn sync off and set it up again."
        }
        _ => "Your changes are kept on this Mac.",
    };
    rsx! {
        Modal { label: "Sync failed", on_close: move |_| close(),
            h2 { class: "font-serif text-xl", "Sync failed" }
            p { class: "text-sm", "{problem.summary()}" }
            p { class: "text-sm text-base-content/70", "{advice}" }
            p { class: "text-xs text-base-content/60", "{last}" }
            crate::ui::Help { label: "Technical details",
                pre { class: "text-xs font-mono whitespace-pre-wrap break-all rounded-box bg-base-200 p-3 text-base-content/80", "{detail}" }
            }
            div { class: "flex justify-end gap-2",
                button { class: "btn", onclick: move |_| close(), "Close" }
                button { class: "btn btn-primary",
                    onclick: move |_| {
                        trigger.request();
                        dialogs.set(None);
                    },
                    "Sync now"
                }
            }
        }
    }
}
