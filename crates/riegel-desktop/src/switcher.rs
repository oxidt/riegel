//! Vault switcher: shows the current vault, lists the others, adds new or
//! existing ones. Choosing a single vault makes it active for the CLI and
//! the browser extension too. On the unlock screen that switches which vault
//! to unlock. While unlocked nothing locks: an open vault is shown, one that
//! is not open yet is unlocked and opened in addition (see [`AddDialog`]),
//! and All Vaults (offered once there are two vaults) asks for the vaults
//! not open yet, one after the other.
//!
//! [`AddDialog`]: crate::links::AddDialog

use dioxus::prelude::*;
use riegel_platform::vaults::{self, VaultRef};

use crate::links::{make_active, same, to_ask};
use crate::ui::Toast;
use crate::vault_icon::{Icons, StackedIcons, VaultIcon, icon_of};
use crate::vault_view::Show;
use crate::{Add, Adding, Current, Opened, Session, use_locker};

#[component]
pub fn VaultSwitcher(#[props(default)] large: bool) -> Element {
    let mut current: Current = use_context();
    let session: Session = use_context();
    let opened: Opened = use_context();
    let mut adding: Adding = use_context();
    let locker = use_locker();
    let icons: Icons = use_context();
    // Only in the vault view.
    let show: Option<Show> = try_use_context();
    let toast: Option<Toast> = try_use_context();
    let mut open = use_signal(|| false);
    let mut naming = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);

    let mut close = move || {
        open.set(false);
        naming.set(None);
        error.set(None);
    };

    let mut switch = move |v: VaultRef| {
        if let Some(mut show) = show {
            let is_open = opened
                .peek()
                .iter()
                .find(|o| same(&o.current.peek().path, &v.path))
                .map(|o| o.current.peek().path.clone());
            match is_open {
                Some(path) => {
                    match make_active(&path) {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            if let (Some(t), Ok(a)) = (toast, vaults::active()) {
                                t.ok(format!(
                                    "“{}” isn't in the vault list: the CLI and the browser keep using “{}”",
                                    v.name, a.name
                                ));
                            }
                        }
                        Err(e) => {
                            error.set(Some(format!("{e:#}")));
                            return;
                        }
                    }
                    show.set(Some(path));
                }
                None => adding.set(Some(Add::One(v))),
            }
            close();
            return;
        }
        if let Err(e) = vaults::set_active(&v.name) {
            error.set(Some(format!("{e:#}")));
            return;
        }
        close();
        if current.peek().path != v.path {
            locker.lock();
            current.set(v);
        }
    };

    let mut create = move || {
        let name = naming().unwrap_or_default();
        let path = match vaults::default_path_for(&name) {
            Ok(p) => p,
            Err(e) => return error.set(Some(format!("{e:#}"))),
        };
        // While unlocked: registered only once the vault exists (see `AddDialog`).
        if show.is_some() {
            adding.set(Some(Add::New(VaultRef {
                name: name.trim().to_owned(),
                path,
            })));
            close();
            return;
        }
        match vaults::add(&name, &path) {
            Ok(v) => switch(v),
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    let open_file = move |_| {
        spawn(async move {
            let Some(file) = rfd::AsyncFileDialog::new()
                .add_filter("Riegel vault", &["json"])
                .pick_file()
                .await
            else {
                return;
            };
            let path = file.path().to_owned();
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Vault".into());
            match vaults::add(&stem, &path) {
                Ok(v) => switch(v),
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        });
    };

    let mut list = vaults::list().unwrap_or_default();
    // Every open vault, also one not (or no longer) in the registry.
    let unlisted: Vec<VaultRef> = opened
        .read()
        .iter()
        .map(|o| o.current.read().clone())
        .filter(|o| !list.iter().any(|v| same(&v.path, &o.path)))
        .collect();
    list.extend(unlisted);
    let open_count = opened.read().len();
    let all_vaults = open_count > 1 || list.iter().filter(|v| v.path.exists()).count() > 1;
    let shown = show.map(|s| s());
    let name = match &shown {
        Some(None) => "All Vaults".to_string(),
        Some(Some(path)) => opened
            .read()
            .iter()
            .find(|o| o.current.peek().path == *path)
            .map_or_else(|| current.read().name.clone(), |o| o.current.read().name.clone()),
        None => current.read().name.clone(),
    };
    // The path with the check mark; none for All Vaults.
    let checked = match shown {
        Some(path) => path,
        None => Some(current.read().path.clone()),
    };
    let icons = icons.read().clone();
    // The open vaults' icons, for All Vaults.
    let stack: Vec<_> = opened
        .read()
        .iter()
        .map(|o| {
            let v = o.current.peek();
            (v.name.clone(), icon_of(&icons, &v.path))
        })
        .collect();
    let shown_icon = checked.as_ref().map(|p| icon_of(&icons, p)).unwrap_or_default();
    let trigger = if large {
        "flex w-fit max-w-full items-center gap-2 -ml-2 px-2 py-1 rounded-lg hover:bg-base-200 cursor-pointer text-base font-semibold"
    } else {
        "btn btn-ghost btn-sm w-full justify-between font-medium"
    };
    rsx! {
        div { class: "relative", class: if large { "min-w-0 flex-1" },
            button { class: trigger, onclick: move |_| open.toggle(), title: "Switch vault",
                span { class: "flex items-center gap-2 min-w-0",
                    if checked.is_none() {
                        StackedIcons { vaults: stack.clone() }
                    } else {
                        VaultIcon { name: name.clone(), icon: shown_icon, large }
                    }
                    span { class: "truncate", "{name}" }
                }
                if large {
                    span { class: "text-base-content/60",
                        crate::ui::Icon { d: r#"<path d="m6 9 6 6 6-6"/>"# }
                    }
                } else {
                    span { class: "text-base-content/50", "▾" }
                }
            }
            if open() {
                // Click-away layer.
                div { class: "fixed inset-0 z-20", onclick: move |_| { open.set(false); naming.set(None); } }
                div { class: "absolute left-0 top-full mt-1 z-30 w-64 rounded-box border border-base-300 bg-base-100 shadow-lg p-1 flex flex-col",
                    class: if large { "max-h-[calc(100vh-64px)] overflow-y-auto [&>button]:py-1 [&>div]:my-0" },
                    if let Some(mut show) = show && all_vaults {
                        button {
                            class: "nav-link flex items-center gap-2 w-full text-left text-sm",
                            onclick: move |_| {
                                open.set(false);
                                show.set(None);
                                // The vaults not open yet, one after the other.
                                let ask = to_ask(session, opened);
                                if !ask.is_empty() {
                                    adding.set(Some(Add::Walk(ask)));
                                }
                            },
                            span { class: "w-4 text-primary", if checked.is_none() { "✓" } }
                            StackedIcons { vaults: stack }
                            span { class: "truncate flex-1", "All Vaults" }
                            span { class: "text-xs text-base-content/50", "{open_count}" }
                        }
                        div { class: "border-t border-base-300 my-1" }
                    }
                    for v in list.iter().cloned() {
                        button {
                            key: "{v.path.display()}",
                            class: "nav-link flex items-center gap-2 w-full text-left text-sm",
                            onclick: move |_| switch(v.clone()),
                            span { class: "w-4 text-primary", if checked.as_ref().is_some_and(|c| same(c, &v.path)) { "✓" } }
                            VaultIcon { name: v.name.clone(), icon: icon_of(&icons, &v.path) }
                            span { class: "truncate", "{v.name}" }
                        }
                    }
                    div { class: "border-t border-base-300 my-1" }
                    if naming().is_some() {
                        div { class: "flex gap-1 p-1",
                            input {
                                class: "input input-sm flex-1",
                                placeholder: "Vault name, e.g. Work",
                                value: naming().unwrap_or_default(),
                                oninput: move |e| naming.set(Some(e.value())),
                                onkeydown: move |e| if e.key() == Key::Enter { create() },
                                onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                            }
                            button { class: "btn btn-sm btn-primary", onclick: move |_| create(), "Create" }
                        }
                    } else {
                        button { class: "nav-link w-full text-left text-sm", onclick: move |_| naming.set(Some(String::new())),
                            span { class: "w-4 inline-block" }
                            "New vault…"
                        }
                    }
                    button { class: "nav-link w-full text-left text-sm", onclick: open_file,
                        span { class: "w-4 inline-block" }
                        "Open vault file…"
                    }
                    if let Some(e) = error() {
                        p { class: "text-xs text-error px-2 py-1", "{e}" }
                    }
                }
            }
        }
    }
}
