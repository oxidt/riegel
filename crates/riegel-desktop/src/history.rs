//! History of an entry, recently deleted entries, set-aside changes and the
//! notices a sync leaves: the change log (format 4) as the Mac shows it.

use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_core::log::{HistoryItem, OpId, PURGE_AFTER_SECS, is_public_field};
use uuid::Uuid;

use crate::sync::SyncTrigger;
use crate::ui::{COPY, EYE, EYE_OFF, Icon, Modal, Toast};
use crate::vault_view::{Dialog, Dialogs};
use crate::{Current, Session, clipboard, store};

/// Field names as the user knows them.
pub fn field_title(name: &str) -> &str {
    match name {
        "name" => "Name",
        "url" => "Website",
        "username" => "Username",
        "password" => "Password",
        "notes" => "Notes",
        "otp" => "One-time code",
        "passkey" => "Passkey",
        "match_mode" => "Matching",
        other => other,
    }
}

fn visible_fields(item: &HistoryItem) -> Vec<String> {
    let mut fields: Vec<String> = item.fields.iter().filter(|f| !f.starts_with('_')).cloned().collect();
    riegel_core::log::display_order(&mut fields);
    fields
}

/// "Password changed", "Username and website changed", "Created".
fn summary(item: &HistoryItem) -> String {
    let titles: Vec<String> = visible_fields(item).iter().map(|f| field_title(f).to_owned()).collect();
    if item.fields.iter().any(|f| f == "_purge") {
        return "Deleted for good".into();
    }
    if item.created {
        return "Created".into();
    }
    match titles.as_slice() {
        [] if item.fields.iter().any(|f| f == "_deleted") => "Deleted or restored".into(),
        [] => "Changed".into(),
        [one] => format!("{one} changed"),
        many if many.len() >= 5 => "Many fields changed".into(),
        [rest @ .., last] => format!("{} and {} changed", rest.join(", "), last.to_lowercase()),
    }
}

/// "just now", "5 min ago", "3 h ago", "2 days ago".
fn ago(secs: u64) -> String {
    let now = riegel_core::now_ms() / 1000;
    let d = now.saturating_sub(secs);
    match d {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", d / 60),
        3600..86_400 => format!("{} h ago", d / 3600),
        _ if d < 2 * 86_400 => "yesterday".into(),
        _ => format!("{} days ago", d / 86_400),
    }
}

fn device_name(vault: &Vault, id: Uuid) -> String {
    if id == vault.log_device() {
        "This Mac".into()
    } else if id.is_nil() {
        "Before history".into()
    } else {
        vault
            .devices()
            .iter()
            .find(|d| d.id == id)
            .map_or_else(|| "Another device".into(), |d| d.name.clone())
    }
}

/// Matching modes in words; other values as they are.
fn shown_value(field: &str, value: String) -> String {
    match (field, value.as_str()) {
        ("match_mode", "domain") => "This site and its subdomains".into(),
        ("match_mode", "exact") => "This site only".into(),
        ("match_mode", _) => format!("{value} (from a newer version; matches nothing here)"),
        _ => value,
    }
}

/// The value as text; `None` when the version set none (removed or empty).
fn value_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) if s.is_empty() => None,
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

/// An entry's changes, newest first; one selected shows its values
/// (everything but name, website, username and matching hidden until
/// revealed) and can be restored after a confirmation. The selection is the
/// version's id, looked up again on every render: a sync that adds or drops
/// versions never makes it point at another one.
#[component]
pub fn HistoryDialog(entry: Uuid, on_close: EventHandler<()>) -> Element {
    let mut session: Session = use_context();
    let current: Current = use_context();
    let toast: Toast = use_context();
    let trigger: SyncTrigger = use_context();
    let mut selected = use_signal(|| None::<OpId>);
    let mut revealed = use_signal(Vec::<String>::new);
    let mut confirming = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    // One parse of the log per render; eligibility comes with it.
    let (items, devices, title) = {
        let guard = session.read();
        let Some(v) = guard.as_ref() else { return rsx! {} };
        let items = v.history(entry).unwrap_or_default();
        let devices: Vec<String> = items.iter().map(|h| device_name(v, h.device)).collect();
        let title = v.get(entry).map(|e| e.name.clone()).ok().or_else(|| {
            let aside = v.set_aside_entries().ok()?;
            aside.into_iter().find(|(id, _)| *id == entry).map(|(_, name)| name)
        });
        (items, devices, title.unwrap_or_default())
    };
    let shown = selected().and_then(|op| items.iter().position(|h| h.op == op));
    let vanished = selected().is_some() && shown.is_none();
    let mut open = move |op: Option<OpId>| {
        revealed.set(Vec::new());
        confirming.set(false);
        error.set(None);
        selected.set(op);
    };
    let restore = move |_| {
        let Some(op) = selected() else { return };
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let result = store(current).modify(vault, |v| Ok(v.restore(entry, op)?));
        drop(guard);
        confirming.set(false);
        match result {
            Ok(id) if id != entry => {
                toast.ok("Restored as a new entry: the original was deleted for good");
                trigger.request();
                on_close.call(());
            }
            Ok(_) => {
                toast.ok("Version restored");
                trigger.request();
                open(None);
            }
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    rsx! {
        Modal { label: "History", wide: true, on_close: move |_| on_close.call(()),
            h2 { class: "font-serif text-xl", if title.is_empty() { "History" } else { "History of “{title}”" } }
            match shown {
                None => rsx! {
                    if vanished {
                        p { role: "status", class: "text-sm text-warning", "That version is no longer in the history (a sync changed it)." }
                    }
                    ul { id: "history-list", class: "flex flex-col gap-1 max-h-96 overflow-y-auto",
                        for (i, h) in items.iter().enumerate() {
                            li { key: "{riegel_core::log::encode_id(&h.op)}",
                                button {
                                    id: "history-{i}",
                                    title: "Version {i + 1}",
                                    class: "w-full text-left rounded-box px-3 py-2 hover:bg-base-200 focus:bg-base-200",
                                    onclick: {
                                        let op = h.op;
                                        move |_| open(Some(op))
                                    },
                                    span { class: "block text-sm font-medium", "{summary(h)}" }
                                    span { class: "block text-xs text-base-content/60", "{ago(h.time)} · {devices[i]}" }
                                    if h.concurrent {
                                        span { class: "block text-xs text-warning", "Changed at the same time on another device; that change was kept" }
                                    }
                                    if h.set_aside {
                                        span { class: "block text-xs text-warning", "Set aside on this Mac" }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "flex justify-end",
                        button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
                    }
                },
                Some(i) => {
                    let h = &items[i];
                    rsx! {
                        div { class: "text-sm",
                            p { class: "font-medium", "{summary(h)}" }
                            p { class: "text-xs text-base-content/60", "{ago(h.time)} · {devices[i]}" }
                        }
                        div { class: "card card-border divide-y divide-base-300 max-h-80 overflow-y-auto",
                            for f in visible_fields(h) {
                                {
                                    let secret = !is_public_field(&f);
                                    let shown = revealed().contains(&f);
                                    let value = h.values.0.get(&f).and_then(value_text).map(|v| shown_value(&f, v));
                                    let has_value = value.is_some();
                                    let copy_value = value.clone().unwrap_or_default();
                                    let text = value.unwrap_or_else(|| "—".into());
                                    let toggle = f.clone();
                                    let what = field_title(&f).to_owned();
                                    rsx! {
                                        div { key: "{f}", class: "flex items-start gap-3 px-4 py-3",
                                            div { class: "flex-1 min-w-0",
                                                p { class: "text-xs text-base-content/60 mb-0.5", "{field_title(&f)}" }
                                                // Whole value, wrapped: two versions that differ late
                                                // in a long value can be told apart before restoring.
                                                p { class: if secret && shown { "font-mono whitespace-pre-wrap break-all" } else if secret { "font-mono" } else { "whitespace-pre-wrap break-words" },
                                                    if secret && !shown && has_value { "{\"•\".repeat(12)}" } else { "{text}" }
                                                }
                                            }
                                            if secret && has_value {
                                                button { class: "btn btn-ghost btn-sm btn-square",
                                                    title: if shown { "Hide {what}" } else { "Show {what}" },
                                                    onclick: move |_| {
                                                        let mut r = revealed.write();
                                                        if let Some(p) = r.iter().position(|x| *x == toggle) { r.remove(p); } else { r.push(toggle.clone()); }
                                                    },
                                                    Icon { d: if shown { EYE_OFF } else { EYE } }
                                                }
                                            }
                                            if has_value {
                                                button { class: "btn btn-ghost btn-sm btn-square", title: "Copy {what}",
                                                    onclick: move |_| match clipboard::copy(copy_value.clone()) {
                                                        Ok(()) => toast.ok(format!("{what} copied — clears in 30 s")),
                                                        Err(e) => toast.err(format!("Copy failed: {e}")),
                                                    },
                                                    Icon { d: COPY }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(e) = error() {
                            div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
                        }
                        if confirming() {
                            div { id: "restore-confirm", class: "alert alert-warning alert-soft text-sm flex flex-col items-stretch gap-2",
                                p { "Restore this version? The current version stays in history." }
                                div { class: "flex gap-2 justify-end",
                                    button { class: "btn btn-sm", onclick: move |_| confirming.set(false), "Cancel" }
                                    button { id: "restore-do", class: "btn btn-sm btn-primary", onclick: restore, "Restore" }
                                }
                            }
                        }
                        div { class: "flex justify-between gap-2",
                            button { class: "btn", onclick: move |_| open(None), "Back" }
                            if h.restorable && !confirming() {
                                button { id: "restore-version", class: "btn btn-primary", onclick: move |_| confirming.set(true), "Restore this version…" }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Deleted entries that can still be restored, with the days left.
#[component]
pub fn RecentlyDeletedDialog(on_close: EventHandler<()>) -> Element {
    let mut session: Session = use_context();
    let current: Current = use_context();
    let toast: Toast = use_context();
    let trigger: SyncTrigger = use_context();
    let now = riegel_core::now_ms() / 1000;
    let mut list: Vec<(Uuid, String, u64)> = session
        .read()
        .as_ref()
        .and_then(|v| v.deleted().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|d| (d.entry.id, d.entry.name.clone(), d.deleted_at))
        .collect();
    list.sort_by_key(|(_, _, at)| std::cmp::Reverse(*at));
    let mut undelete = move |id: Uuid| {
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let result = store(current).modify(vault, |v| Ok(v.undelete(id)?));
        drop(guard);
        match result {
            Ok(()) => {
                toast.ok("Restored");
                trigger.request();
            }
            Err(e) => toast.err(format!("{e:#}")),
        }
    };
    rsx! {
        Modal { label: "Recently deleted", wide: true, on_close: move |_| on_close.call(()),
            h2 { class: "font-serif text-xl", "Recently deleted" }
            if list.is_empty() {
                p { class: "text-sm text-base-content/60", "No deleted entries. Deleted entries stay here for 90 days." }
            } else {
                p { class: "text-sm text-base-content/60", "Deleted entries stay here for 90 days, then they are gone for good." }
                ul { id: "deleted-list", class: "flex flex-col gap-1 max-h-96 overflow-y-auto",
                    for (id, name, at) in list {
                        li { key: "{id}", class: "flex items-center gap-3 px-3 py-2 rounded-box bg-base-200",
                            div { class: "flex-1 min-w-0",
                                p { class: "text-sm font-medium truncate", if name.is_empty() { "Unnamed" } else { "{name}" } }
                                p { class: "text-xs text-base-content/60",
                                    {
                                        let days = (at + PURGE_AFTER_SECS).saturating_sub(now).div_ceil(86_400);
                                        if days == 1 { "1 day left".to_string() } else { format!("{days} days left") }
                                    }
                                }
                            }
                            button { class: "btn btn-sm", onclick: move |_| undelete(id), "Restore" }
                        }
                    }
                }
            }
            div { class: "flex justify-end",
                button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
            }
        }
    }
}

/// Entries with changes a sync or a purge removed, kept on this Mac.
#[component]
pub fn SetAsideDialog(on_close: EventHandler<()>) -> Element {
    let session: Session = use_context();
    let mut dialogs: Dialogs = use_context();
    let list: Vec<(Uuid, String)> = session
        .read()
        .as_ref()
        .and_then(|v| v.set_aside_entries().ok())
        .unwrap_or_default();
    rsx! {
        Modal { label: "Set aside", wide: true, on_close: move |_| on_close.call(()),
            h2 { class: "font-serif text-xl", "Set aside" }
            p { class: "text-sm text-base-content/70",
                "This Mac keeps changes removed by sync for 90 days. Open an entry to restore a version."
            }
            if list.is_empty() {
                p { class: "text-sm text-base-content/60", "Nothing is set aside." }
            }
            ul { class: "flex flex-col gap-1",
                for (id, name) in list {
                    li { key: "{id}",
                        button { class: "w-full text-left rounded-box px-3 py-2 bg-base-200 hover:bg-base-300",
                            onclick: move |_| dialogs.set(Some(Dialog::History(id))),
                            if name.is_empty() { "Unnamed" } else { "{name}" }
                        }
                    }
                }
            }
            div { class: "flex justify-end",
                button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
            }
        }
    }
}

/// The latest thing a sync reported, in place of the sync status line until
/// dismissed, with "Show" where there is something to show.
#[component]
pub fn NoticeLine() -> Element {
    let mut session: Session = use_context();
    let current: Current = use_context();
    let mut dialogs: Dialogs = use_context();
    // The oldest first; acknowledging it shows the next.
    let Some(notice) = session.read().as_ref().and_then(|v| v.notices().first().cloned()) else {
        return rsx! {};
    };
    let text = notice.text.replace(" (`riegel sync status` lists them)", "");
    let text = text.get(..1).map(|f| f.to_uppercase() + &text[1..]).unwrap_or(text);
    let aside = notice.text.contains("set aside");
    // Only the notice shown is acknowledged, by its own id (stored); the
    // next shows then.
    let id = notice.id;
    let mut acknowledge = move || {
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let _ = store(current).modify(vault, |v| Ok(v.remove_notice(id)));
    };
    rsx! {
        div { id: "notice", role: "status", class: "flex items-center gap-1 px-3 py-1.5 border-t border-base-300 text-xs bg-info/10",
            span { class: "flex-1 min-w-0 line-clamp-2", title: "{text}.", "{text}." }
            if aside {
                button { class: "btn btn-ghost btn-xs", onclick: move |_| { acknowledge(); dialogs.set(Some(Dialog::SetAside)); }, "Show" }
            }
            button { class: "btn btn-ghost btn-xs", title: "Dismiss", onclick: move |_| acknowledge(), "OK" }
        }
    }
}
