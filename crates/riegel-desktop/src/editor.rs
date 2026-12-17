use anyhow::bail;
use dioxus::prelude::*;
use riegel_core::{EntryInput, MatchMode, Otp, generate_password};

use crate::sync::SyncTrigger;
use crate::ui::{EYE, EYE_OFF, GENERATE, Header, Icon, Toast, host};
use crate::vault_view::Selection;
use crate::{Current, Session, store};

/// Add/edit form for one entry. `on_change` reports the selection to show
/// once the editor closes: the entry after save/cancel, `None` after delete
/// or cancelling a new entry.
#[component]
pub fn Editor(selection: Selection, on_change: EventHandler<Option<Selection>>) -> Element {
    let mut session: Session = use_context();
    let toast: Toast = use_context();
    let current: Current = use_context();
    let sync: SyncTrigger = use_context();

    // The entry as loaded, to detect edits made elsewhere before saving.
    let original = use_signal(|| match selection {
        Selection::Entry(id) => session.peek().as_ref().and_then(|v| v.get(id).ok().cloned()),
        Selection::New => None,
    });
    // Initial field values, read once per mount.
    let initial = use_hook(|| {
        original.peek().as_ref().map(|e| {
            (
                e.name.clone(),
                e.url.clone().unwrap_or_default(),
                e.username.clone(),
                e.password.clone(),
                e.notes.clone(),
                e.match_mode == MatchMode::Exact,
                e.otp.clone().unwrap_or_default(),
            )
        })
    });
    let (name0, url0, user0, pass0, notes0, exact0, otp0) = initial.unwrap_or_default();
    let mut name = use_signal(|| name0);
    let mut url = use_signal(|| url0);
    let mut username = use_signal(|| user0);
    let mut password = use_signal(|| pass0);
    let mut notes = use_signal(|| notes0);
    let mut exact = use_signal(|| exact0);
    let mut otp = use_signal(|| otp0);
    let mut reveal = use_signal(|| false);
    let mut confirm_delete = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let save = move |_| {
        let url = url().trim().to_string();
        let input = EntryInput {
            name: name().trim().to_string(),
            url: (!url.is_empty()).then_some(url),
            username: username(),
            password: password(),
            notes: notes(),
            match_mode: if exact() { MatchMode::Exact } else { MatchMode::Domain },
            otp: Some(otp().trim().to_string()).filter(|s| !s.is_empty()),
        };
        if input.name.is_empty() {
            error.set(Some("Name is required".into()));
            return;
        }
        if let Some(Err(e)) = input.otp.as_deref().map(Otp::parse) {
            error.set(Some(format!("One-time code: {e}")));
            return;
        }
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let expected = original.peek().clone();
        let result = store(current).modify(vault, |v| match selection {
            Selection::New => Ok(v.add(input).id),
            Selection::Entry(id) => {
                if v.get(id).ok() != expected.as_ref() {
                    bail!("This entry was changed elsewhere — reopen it to see the latest version.");
                }
                v.update(id, input)?;
                Ok(id)
            }
        });
        drop(guard);
        match result {
            Ok(id) => {
                toast.ok("Saved");
                sync.request();
                on_change.call(Some(Selection::Entry(id)));
            }
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    let cancel = move |_| {
        on_change.call(match selection {
            Selection::New => None,
            sel => Some(sel),
        })
    };

    let delete = move |_| {
        let Selection::Entry(id) = selection else { return };
        if !confirm_delete() {
            confirm_delete.set(true);
            return;
        }
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let result = store(current).modify(vault, |v| Ok(v.remove(id).map(|_| ())?));
        drop(guard);
        match result {
            Ok(()) => {
                toast.ok("Deleted");
                sync.request();
                on_change.call(None);
            }
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    let title = match (selection, name().trim()) {
        (Selection::New, "") => "New entry".to_string(),
        (_, n) => n.to_string(),
    };
    let subtitle = Some(match url().trim() {
        "" => {
            if selection == Selection::New {
                "Not saved yet".to_string()
            } else {
                "Editing".to_string()
            }
        }
        u => host(u),
    });

    rsx! {
        Header { title, subtitle,
            button { class: "btn btn-sm btn-ghost", onclick: cancel, "Cancel" }
            button { class: "btn btn-sm btn-primary", onclick: save, "Save" }
        }
        div { class: "max-w-xl mx-auto px-8 py-6 flex flex-col gap-4",
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "name", "Name" }
                input {
                    id: "name",
                    class: "input w-full",
                    value: name(),
                    oninput: move |e| name.set(e.value()),
                    // `autofocus` only fires on page load, so focus new entries explicitly.
                    onmounted: move |e| async move {
                        if selection == Selection::New {
                            let _ = e.set_focus(true).await;
                        }
                    },
                }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "url", "Website" }
                input { id: "url", class: "input w-full", value: url(), placeholder: "https://example.com",
                    oninput: move |e| url.set(e.value()),
                }
                label { class: "fieldset-label cursor-pointer mt-1",
                    input { r#type: "checkbox", class: "checkbox checkbox-xs", checked: exact(),
                        disabled: url().trim().is_empty(),
                        onchange: move |e| exact.set(e.checked()),
                    }
                    "Only this exact host (no subdomains)"
                }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "username", "Username" }
                input { id: "username", class: "input w-full", value: username(),
                    oninput: move |e| username.set(e.value()),
                }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "password", "Password" }
                div { class: "join w-full",
                    input {
                        id: "password",
                        class: "input join-item flex-1 font-mono",
                        r#type: if reveal() { "text" } else { "password" },
                        value: password(),
                        oninput: move |e| password.set(e.value()),
                    }
                    button { class: "btn join-item btn-square",
                        title: if reveal() { "Hide password" } else { "Show password" },
                        onclick: move |_| reveal.toggle(),
                        Icon { d: if reveal() { EYE_OFF } else { EYE } }
                    }
                    button { class: "btn join-item btn-square", title: "Generate a strong password",
                        onclick: move |_| match generate_password(20, true) {
                            Ok(p) => {
                                password.set(p.to_string());
                                reveal.set(true);
                            }
                            Err(e) => error.set(Some(e.to_string())),
                        },
                        Icon { d: GENERATE }
                    }
                }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "otp", "One-time code (2FA)" }
                input {
                    id: "otp",
                    class: "input w-full font-mono",
                    r#type: "password",
                    placeholder: "Setup key or otpauth:// link",
                    value: otp(),
                    oninput: move |e| otp.set(e.value()),
                }
                p { class: "text-xs text-base-content/60",
                    "The key the site shows next to the QR code (\"can't scan?\")."
                }
            }
            fieldset { class: "fieldset",
                label { class: "fieldset-label", r#for: "notes", "Notes" }
                textarea { id: "notes", class: "textarea w-full", rows: 3, value: notes(),
                    oninput: move |e| notes.set(e.value()),
                }
            }
            // Kept apart from Save so a misclick can't delete.
            if selection != Selection::New {
                div { class: "flex justify-end border-t border-base-300 pt-4 mt-2",
                    button {
                        class: if confirm_delete() { "btn btn-sm btn-error" } else { "btn btn-sm btn-ghost text-error" },
                        onclick: delete,
                        if confirm_delete() { "Really delete?" } else { "Delete entry" }
                    }
                }
            }
        }
    }
}
