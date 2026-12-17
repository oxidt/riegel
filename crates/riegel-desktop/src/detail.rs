use dioxus::prelude::*;
use std::time::Duration;

use riegel_core::passkey::Summary;
use riegel_core::{MatchMode, Otp};
use uuid::Uuid;

use crate::agent_settings::AgentSettings;
use crate::sync::SyncTrigger;
use crate::ui::{COPY, EYE, EYE_OFF, Header, Icon, MENU_ITEM, Menu, PENCIL, Toast, host};
use crate::vault_view::{Dialog, Dialogs};
use crate::{Current, Session, clipboard, store};

/// Read-only view of one entry: copy username/password, switch to editing.
#[component]
pub fn Detail(id: Uuid, on_edit: EventHandler<()>) -> Element {
    let mut session: Session = use_context();
    let toast: Toast = use_context();
    let mut dialogs: Dialogs = use_context();
    let current: Current = use_context();
    let sync: SyncTrigger = use_context();
    let mut reveal = use_signal(|| false);
    let mut confirm_remove = use_signal(|| false);

    let Some(e) = session.read().as_ref().and_then(|v| v.get(id).ok().cloned()) else {
        return rsx! {};
    };
    let copy = move |value: String, what: &'static str| match clipboard::copy(value) {
        Ok(()) => toast.ok(format!("{what} copied — clears in 30 s")),
        Err(err) => toast.err(format!("Copy failed: {err}")),
    };
    let (user, pass) = (e.username.clone(), e.password.clone());
    // Fixed length so the mask doesn't leak the password length.
    let shown = if e.password.is_empty() {
        "—".to_string()
    } else if reveal() {
        e.password.clone()
    } else {
        "•".repeat(12)
    };
    let no_password = e.password.is_empty();
    let passkey = e.passkey.as_deref().map(Summary::of);
    let remove_passkey = move |_| {
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let result = store(current).modify(vault, |v| Ok(v.remove_passkey(id)?));
        drop(guard);
        confirm_remove.set(false);
        match result {
            Ok(()) => {
                toast.ok("Passkey removed");
                sync.request();
            }
            Err(err) => toast.err(format!("{err:#}")),
        }
    };

    rsx! {
        Header { title: e.name.clone(), subtitle: e.url.as_deref().map(host),
            button { class: "btn btn-sm", onclick: move |_| on_edit.call(()),
                Icon { d: PENCIL }
                "Edit"
            }
            Menu { id: "entry-menu", title: "More for this entry",
                button { class: MENU_ITEM, role: "menuitem",
                    onclick: move |_| dialogs.set(Some(Dialog::History(id))),
                    "History…"
                }
                if passkey.is_some() {
                    button { class: MENU_ITEM, role: "menuitem",
                        onclick: move |_| confirm_remove.set(true),
                        "Remove passkey…"
                    }
                }
            }
        }
        div { class: "max-w-xl mx-auto px-8 py-6 flex flex-col gap-4",
            if confirm_remove() && passkey.is_some() {
                div { id: "passkey-remove-confirm", class: "alert alert-warning alert-soft text-sm flex flex-col items-stretch gap-2",
                    p { "Remove this passkey? You can no longer sign in with it from Riegel; it stays in the history." }
                    div { class: "flex gap-2 justify-end",
                        button { class: "btn btn-sm", onclick: move |_| confirm_remove.set(false), "Cancel" }
                        button { class: "btn btn-sm btn-error", onclick: remove_passkey, "Remove" }
                    }
                }
            }
            div { class: "card card-border divide-y divide-base-300",
                Row { label: "Username",
                    actions: rsx! {
                        button { class: "btn btn-ghost btn-sm btn-square", title: "Copy username",
                            disabled: e.username.is_empty(),
                            onclick: move |_| copy(user.clone(), "Username"),
                            Icon { d: COPY }
                        }
                    },
                    p { class: "truncate", if e.username.is_empty() { "—" } else { "{e.username}" } }
                }
                Row { label: "Password",
                    actions: rsx! {
                        button { class: "btn btn-ghost btn-sm btn-square",
                            title: if reveal() { "Hide password" } else { "Show password" },
                            disabled: no_password,
                            onclick: move |_| reveal.toggle(),
                            Icon { d: if reveal() { EYE_OFF } else { EYE } }
                        }
                        button { class: "btn btn-ghost btn-sm btn-square", title: "Copy password",
                            disabled: no_password,
                            onclick: move |_| copy(pass.clone(), "Password"),
                            Icon { d: COPY }
                        }
                    },
                    p { class: "font-mono truncate", "{shown}" }
                }
                if let Some(secret) = e.otp.clone() {
                    OtpRow { secret }
                }
                if let Some(pk) = &passkey {
                    Row { label: "Passkey", actions: rsx! {},
                        if pk.usable {
                            p { class: "truncate", "{pk.rp_id} · {pk.user_name}" }
                            p { class: "text-xs text-base-content/60", "Created {date(pk.created_at)}" }
                        } else {
                            p { class: "text-sm text-base-content/60", "From a newer version of Riegel; kept, not used here" }
                        }
                    }
                }
                if let Some(url) = &e.url {
                    Row { label: "Website", actions: rsx! {},
                        p { class: "flex items-center gap-2 min-w-0",
                            span { class: "truncate", "{url}" }
                            if e.match_mode == MatchMode::Exact {
                                span { class: "badge badge-sm badge-soft shrink-0", title: "Subdomains don't match", "Exact host" }
                            }
                        }
                    }
                }
                if !e.notes.is_empty() {
                    Row { label: "Notes", actions: rsx! {},
                        p { class: "whitespace-pre-wrap break-words", "{e.notes}" }
                    }
                }
                if cfg!(unix) {
                    AgentSettings { id }
                }
            }
        }
    }
}

/// Unix seconds → `2026-11-20`.
fn date(secs: u64) -> String {
    jiff::Timestamp::from_second(secs as i64).map_or_else(|_| "—".into(), |t| t.strftime("%Y-%m-%d").to_string())
}

/// Current code with a countdown; re-renders itself every second.
#[component]
fn OtpRow(secret: String) -> Element {
    let toast: Toast = use_context();
    // Parsed per render, not once: a sync can replace the secret under us.
    let otp = Otp::parse(&secret);
    let mut tick = use_signal(|| 0u64);
    use_future(move || async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            tick += 1;
        }
    });
    tick();

    let code = match &otp {
        Ok(otp) => otp.now(),
        Err(e) => {
            return rsx! {
                Row { label: "One-time code", actions: rsx! {},
                    p { class: "text-sm text-error", "{e}" }
                }
            };
        }
    };
    // "123456" → "123 456" for reading; copied without the space.
    let (a, b) = code.code.split_at(code.code.len() / 2);
    let urgent = code.remaining <= 5;
    rsx! {
        Row { label: "One-time code",
            actions: rsx! {
                button { class: "btn btn-ghost btn-sm btn-square", title: "Copy code",
                    onclick: move |_| {
                        let Ok(otp) = Otp::parse(&secret) else { return };
                        match clipboard::copy(otp.now().code) {
                            Ok(()) => toast.ok("Code copied — clears in 30 s"),
                            Err(err) => toast.err(format!("Copy failed: {err}")),
                        }
                    },
                    Icon { d: COPY }
                }
            },
            p { class: "flex items-baseline gap-3",
                span { class: "font-mono text-lg tracking-wider", "{a} {b}" }
                span { class: if urgent { "text-xs text-error" } else { "text-xs text-base-content/60" }, "{code.remaining} s" }
            }
        }
    }
}

#[component]
fn Row(label: &'static str, children: Element, actions: Element) -> Element {
    rsx! {
        div { class: "flex items-center gap-3 px-4 py-3",
            div { class: "flex-1 min-w-0",
                p { class: "text-xs text-base-content/60 mb-0.5", "{label}" }
                {children}
            }
            div { class: "flex items-center gap-1", {actions} }
        }
    }
}
