//! The synced vault's devices (in the sync settings), removing one, the
//! recovery kit, repairing the synced copy and rotating the sync key. All
//! bucket work runs off the UI thread through `riegel_platform::sync` and
//! `riegel_platform::pairing`.

use dioxus::prelude::*;
use jiff::Timestamp;
use riegel_core::{Device, Vault};
use riegel_platform::sync::{self, RemovalChanged, RemovalPlan, RepairCase, RepairPlan};
use riegel_platform::{pairing, qr};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::connect_device::blocking;
use crate::sync::SyncTrigger;
use crate::ui::{Modal, Toast};
use crate::vault_view::{Dialog, Dialogs};
use crate::{Current, Session, clipboard, store};

/// `2026-11-20`.
fn date(ms: u64) -> String {
    Timestamp::from_millisecond(ms as i64).map_or_else(|_| "—".into(), |t| t.strftime("%Y-%m-%d").to_string())
}

/// Reloads the session from the file after a change made off the UI thread.
async fn reload(session: Session, current: Current) {
    let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
        return;
    };
    let store = store(current);
    let expected = key.clone();
    if let Ok(v) = blocking(move || Ok(Vault::unlock_with_key(&store.load()?, key)?)).await {
        crate::refresh(session, &expected, v);
    }
}

/// The device list for the sync settings: name, added date, this Mac,
/// recovery kits; removed ones behind a toggle; Remove per device.
#[component]
pub fn DevicesSection() -> Element {
    let session: Session = use_context();
    let mut dialogs: Dialogs = use_context();
    let mut show_removed = use_signal(|| false);
    let mut removing = use_signal(|| None::<Uuid>);
    let (devices, me) = {
        let guard = session.read();
        let Some(v) = guard.as_ref() else { return rsx! {} };
        (v.devices().to_vec(), v.device_id())
    };
    let removed = devices.iter().filter(|d| d.is_removed()).count();
    if let Some(id) = removing() {
        return rsx! { RemoveDialog { id, on_close: move |_| removing.set(None) } };
    }
    rsx! {
        div { class: "card card-border divide-y divide-base-300 text-sm",
            for d in devices.iter().filter(|d| show_removed() || !d.is_removed()).cloned() {
                div { key: "{d.id}", id: "device-{d.id}", class: "flex items-center gap-3 px-4 py-2",
                    div { class: "min-w-0 flex-1",
                        div { class: "flex min-w-0 items-center gap-2",
                            span { class: "min-w-0 truncate", title: "{d.name}", "{d.name}" }
                            if Some(d.id) == me { span { class: "badge badge-sm shrink-0", "this Mac" } }
                            if d.is_recovery_kit() { span { class: "badge badge-sm badge-warning shrink-0", "recovery kit" } }
                            if !d.is_removed() && !d.is_post_quantum() {
                                span { class: "badge badge-sm badge-warning shrink-0",
                                    title: if d.is_recovery_kit() { "Make a new recovery kit, then remove this one" } else { "Switches on its next sync with this version of Riegel (or remove it)" },
                                    "key not quantum-safe"
                                }
                            }
                            if d.is_removed() { span { class: "badge badge-sm badge-error shrink-0", "removed" } }
                        }
                        div { class: "text-xs text-base-content/60 tabular-nums", "added {date(d.added_at)}" }
                    }
                    if !d.is_removed() {
                        button { class: "btn btn-ghost btn-xs text-error",
                            onclick: move |_| removing.set(Some(d.id)),
                            "Remove…"
                        }
                    }
                }
            }
        }
        div { class: "flex flex-wrap items-center justify-between gap-2",
            if removed > 0 {
                label { class: "label text-xs",
                    input { r#type: "checkbox", class: "checkbox checkbox-xs", checked: show_removed(),
                        onchange: move |e| show_removed.set(e.checked()),
                    }
                    "Show {removed} removed"
                }
            } else {
                span {}
            }
            div { class: "flex gap-2",
                button { class: "btn btn-sm",
                    title: "Checks the synced copy and offers to replace it if it is missing, damaged or rolled back",
                    onclick: move |_| dialogs.set(Some(Dialog::Repair)),
                    "Check and repair…"
                }
                button { class: "btn btn-sm", onclick: move |_| dialogs.set(Some(Dialog::RecoveryKit)), "Recovery kit…" }
                RotateButton {}
            }
        }
    }
}

/// Plans the removal from the latest verified copy, shows what changes and
/// who keeps access, and removes only what it showed.
#[component]
fn RemoveDialog(id: Uuid, on_close: EventHandler<()>) -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let toast: Toast = use_context();
    let mut plan = use_signal(|| None::<RemovalPlan>);
    let mut also = use_signal(|| false);
    let mut busy = use_signal(|| true);
    let mut error = use_signal(|| None::<String>);
    let mut note = use_signal(|| None::<String>);
    let mut make_plan = move || {
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        // Nothing to confirm until the new list is on screen.
        plan.set(None);
        also.set(false);
        busy.set(true);
        spawn(async move {
            match blocking(move || sync::plan_removal(&store, &key, id)).await {
                Ok(p) => plan.set(Some(p)),
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
            busy.set(false);
        });
    };
    use_hook(make_plan);
    let remove = move |_| {
        let (Some(p), Some(key)) = (plan(), session.peek().as_ref().map(|v| v.key().clone())) else {
            return;
        };
        let store = store(current);
        let with_added = also();
        busy.set(true);
        error.set(None);
        spawn(async move {
            let this_mac = p.this_device;
            let result = blocking(move || sync::execute_removal(&store, &key, &p, with_added, this_mac)).await;
            busy.set(false);
            match result {
                Ok(removed) => {
                    reload(session, current).await;
                    let names: Vec<_> = removed.iter().map(|d| format!("“{}”", d.name)).collect();
                    toast.ok(format!("Removed {}", names.join(", ")));
                    on_close.call(());
                }
                Err(e) if e.is::<RemovalChanged>() => {
                    note.set(Some("The device list changed meanwhile. Review it again.".into()));
                    make_plan();
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };
    let row = |d: &Device| format!("{} · added {}", d.name, date(d.added_at));
    rsx! {
        Modal { label: "Remove device", wide: true, on_close: move |_| if !busy() { on_close.call(()) },
            if let Some(p) = plan() {
                h2 { class: "font-serif text-xl",
                    if p.this_device { "Remove this Mac from sync?" } else { "Remove “{p.target.name}”?" }
                }
                if p.this_device {
                    p { class: "text-sm",
                        "This Mac keeps its local vault but loses access to future syncs."
                    }
                } else {
                    p { class: "text-sm",
                        "This device loses access to future changes. Other devices get a new key on their next sync."
                    }
                }
                if let Some(n) = note() {
                    div { role: "status", class: "alert alert-info alert-soft text-sm", "{n}" }
                }
                if !p.added.is_empty() && !p.this_device {
                    div { class: "text-sm",
                        p { class: "font-medium", "Added through it (a hint: the device that adds an entry writes it):" }
                        ul { class: "list-disc pl-5",
                            for d in p.added.iter() { li { key: "{d.id}", "{row(d)}" } }
                        }
                        label { class: "label mt-1",
                            input { id: "remove-also", r#type: "checkbox", class: "checkbox checkbox-sm", checked: also(),
                                onchange: move |e| also.set(e.checked()),
                            }
                            "Also remove these"
                        }
                    }
                }
                div { class: "text-sm",
                    p { class: "font-medium", "Keep access:" }
                    ul { class: "list-disc pl-5",
                        for d in p.remaining.iter() { li { key: "{d.id}", "{row(d)}" } }
                        if !also() { for d in p.added.iter() { li { key: "k{d.id}", "{row(d)}" } } }
                    }
                }
                p { class: "text-xs text-base-content/60",
                    "The device keeps the bucket access key. Rotate it at your storage provider and replace any existing recovery kit."
                }
            } else if busy() {
                p { class: "text-sm flex items-center gap-2",
                    span { class: "loading loading-spinner loading-sm" }
                    "Checking the latest device list…"
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            div { class: "flex justify-end gap-2",
                button { class: "btn", disabled: busy(), onclick: move |_| on_close.call(()), "Cancel" }
                button { id: "remove-confirm", class: "btn btn-error", disabled: busy() || plan().is_none(), onclick: remove,
                    if busy() { span { class: "loading loading-spinner loading-sm" } }
                    "Remove"
                }
            }
        }
    }
}

/// A new sync key for every device, with a one-line explanation.
#[component]
fn RotateButton() -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let toast: Toast = use_context();
    let mut busy = use_signal(|| false);
    rsx! {
        button { class: "btn btn-sm",
            title: "Replaces the shared sync key; every device switches on its next sync. Nobody loses access.",
            disabled: busy(),
            onclick: move |_| {
                let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else { return };
                let store = store(current);
                busy.set(true);
                spawn(async move {
                    let result = blocking(move || sync::rotate(&store, &key, &[])).await;
                    busy.set(false);
                    reload(session, current).await;
                    match result {
                        Ok(epoch) => toast.ok(format!("New sync key (#{epoch}); the other devices switch on their next sync")),
                        Err(e) => toast.err(format!("{e:#}")),
                    }
                });
            },
            if busy() { span { class: "loading loading-spinner loading-xs" } }
            "Rotate sync key"
        }
    }
}

/// Creates a recovery kit after the master password (not Touch ID) and
/// shows it once, as text and QR code. Never written to disk or logs.
#[component]
pub fn RecoveryKitDialog(on_close: EventHandler<()>) -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let mut password = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    // The text is the kit; the QR code only an extra (a long kit may not fit one).
    let mut kit = use_signal(|| None::<(Zeroizing<String>, Option<Zeroizing<String>>)>);
    let mut create = move || {
        if busy() || password().is_empty() {
            return;
        }
        let pw = Zeroizing::new(password());
        let store = store(current);
        busy.set(true);
        error.set(None);
        spawn(async move {
            let result = blocking(move || {
                // Deliberately the master password: the kit opens the whole vault.
                let vault = store.unlock_password(&pw)?;
                let text = pairing::create_recovery_kit(&store, vault.key())?;
                let svg = qr::Matrix::new(&text).ok().map(|m| m.to_svg(4));
                Ok((text, svg))
            })
            .await;
            busy.set(false);
            password.set(String::new());
            match result {
                Ok(k) => {
                    kit.set(Some(k));
                    reload(session, current).await;
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };
    rsx! {
        Modal { label: "Recovery kit", wide: true, on_close: move |_| if !busy() { on_close.call(()) },
            h2 { class: "font-serif text-xl", "Recovery kit" }
            if let Some((text, svg)) = kit.read().as_ref() {
                div { role: "alert", class: "alert alert-warning alert-soft text-sm",
                    "Save this kit securely now. It appears only once and gives full vault access, including the bucket access key. Replace it after removing a device."
                }
                if let Some(svg) = svg {
                    div { class: "mx-auto rounded-lg bg-white p-2", style: "width: min(300px, 60vh); aspect-ratio: 1;",
                        dangerous_inner_html: "{**svg}",
                    }
                } else {
                    p { class: "text-xs text-base-content/60", "Too long for a QR code: keep the text below." }
                }
                p { id: "kit-text", class: "font-mono text-xs break-all select-all", "{**text}" }
                div { class: "flex justify-end gap-2",
                    button { class: "btn",
                        onclick: move |_| {
                            if let Some((t, _)) = kit.peek().as_ref() {
                                let _ = clipboard::copy(t.to_string());
                            }
                        },
                        "Copy"
                    }
                    button { class: "btn btn-primary", onclick: move |_| on_close.call(()), "Done" }
                }
            } else {
                p { class: "text-sm text-base-content/70",
                    "Recover this vault even if you lose every device."
                }
                crate::ui::Help { label: "How to use or remove a kit",
                    "On a new computer, run "
                    code { class: "font-mono text-xs", "riegel sync recover" }
                    ". Remove the kit from the device list when you no longer need it."
                }
                input { id: "kit-password", class: "input w-full", r#type: "password", placeholder: "Master password",
                    value: password(),
                    onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                    oninput: move |e| password.set(e.value()),
                    onkeydown: move |e| if e.key() == Key::Enter { create() },
                }
                if let Some(e) = error() {
                    div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
                }
                div { class: "flex justify-end gap-2",
                    button { class: "btn", disabled: busy(), onclick: move |_| on_close.call(()), "Cancel" }
                    button { class: "btn btn-primary", disabled: busy(), onclick: move |_| create(),
                        if busy() { span { class: "loading loading-spinner loading-sm" } }
                        "Create recovery kit"
                    }
                }
            }
        }
    }
}

/// Replaces a damaged, rolled back or missing synced copy after showing who
/// gets the new key and a typed "repair". Never offered for a removed Mac.
#[component]
pub fn RepairDialog(on_close: EventHandler<()>) -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let toast: Toast = use_context();
    let trigger: SyncTrigger = use_context();
    let mut plan = use_signal(|| None::<RepairPlan>);
    let mut typed = use_signal(String::new);
    let mut busy = use_signal(|| true);
    let mut error = use_signal(|| None::<String>);
    use_hook(move || {
        let key = session.peek().as_ref().map(|v| v.key().clone());
        let store = store(current);
        spawn(async move {
            let Some(key) = key else { return };
            match blocking(move || sync::repair_check(&store, &key)).await {
                Ok(p) => plan.set(Some(p)),
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
            busy.set(false);
        });
    });
    let repair = move |_| {
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        busy.set(true);
        spawn(async move {
            let Some(confirmed) = plan() else { return };
            let result = blocking(move || sync::repair(&store, &key, &confirmed)).await;
            busy.set(false);
            match result {
                Err(e) if e.is::<sync::RepairChanged>() => {
                    // Show the new list and ask again; nothing to confirm
                    // until it is on screen.
                    plan.set(None);
                    typed.set(String::new());
                    error.set(Some(format!("{e:#}")));
                    let (key, store) = match session.peek().as_ref().map(|v| v.key().clone()) {
                        Some(k) => (k, crate::store(current)),
                        None => return,
                    };
                    busy.set(true);
                    match blocking(move || sync::repair_check(&store, &key)).await {
                        Ok(p) => plan.set(Some(p)),
                        Err(e) => error.set(Some(format!("{e:#}"))),
                    }
                    busy.set(false);
                }
                Ok(epoch) => {
                    reload(session, current).await;
                    toast.ok(format!("Synced copy replaced (sync key #{epoch})"));
                    trigger.request();
                    on_close.call(());
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };
    let what = |c: RepairCase| match c {
        RepairCase::Missing => "is missing",
        RepairCase::Unreadable => "is missing or inaccessible. Repair won’t overwrite an existing copy",
        RepairCase::Rollback => "is older than this Mac’s copy",
        RepairCase::Damaged => "is damaged or failed verification",
    };
    rsx! {
        Modal { label: "Repair the synced copy", wide: true, on_close: move |_| if !busy() { on_close.call(()) },
            h2 { class: "font-serif text-xl", "Repair the synced copy" }
            if let Some(p) = plan() {
                p { class: "text-sm",
                    "The synced copy {what(p.case)}. Repair uses this Mac’s vault and a new sync key. You’ll lose changes saved only in the synced copy."
                }
                div { class: "text-sm",
                    p { class: "font-medium", "These devices get the new key:" }
                    ul { class: "list-disc pl-5", for d in p.devices.iter() { li { key: "{d.id}", "{d.name}" } } }
                    p { class: "text-xs text-base-content/60 mt-1",
                        "A removed device listed here will regain access. If you see one, cancel and repair from a device that recorded the removal."
                    }
                }
                label { class: "text-sm", "Type “repair” to continue:" }
                input { id: "repair-confirm", class: "input w-full", value: typed(),
                    oninput: move |e| typed.set(e.value()),
                }
            } else if busy() {
                p { class: "text-sm flex items-center gap-2", span { class: "loading loading-spinner loading-sm" } "Checking the synced copy…" }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            div { class: "flex justify-end gap-2",
                button { class: "btn", disabled: busy(), onclick: move |_| on_close.call(()), "Cancel" }
                button { class: "btn btn-error", disabled: busy() || plan().is_none() || typed().trim() != "repair", onclick: repair,
                    "Repair"
                }
            }
        }
    }
}
