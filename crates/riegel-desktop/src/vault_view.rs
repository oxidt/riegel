use std::path::PathBuf;

use dioxus::dioxus_core::current_scope_id;
use dioxus::prelude::*;
use riegel_platform::vaults::{self, VaultRef};
use uuid::Uuid;

use crate::approvals::ApprovalsDialog;
use crate::connect_device::ConnectDialog;
use crate::detail::Detail;
use crate::devices::{RecoveryKitDialog, RepairDialog};
use crate::editor::Editor;
use crate::history::{HistoryDialog, RecentlyDeletedDialog, SetAsideDialog};
use crate::links::{AddDialog, LinksDialog, make_active, same, use_linker};
use crate::switcher::VaultSwitcher;
use crate::sync::{SyncStatus, SyncTrigger, Syncer};
use crate::sync_settings::SyncSettings;
use crate::sync_setup::SetupSync;
use crate::sync_status::{Banner, Details, StatusLine};
use crate::ui::{Avatar, Icon, LOCK, MENU_ITEM, Menu, PLUS, ToastView, host, use_toast};
use crate::vault_icon::{DetailsDialog, Icons, VaultIcon, icon_of};
use crate::{Add, Adding, Current, Linked, Open, Opened, Session, Stale, use_locker};

/// The dialog open over the vault view, if any. Provided as context.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Dialog {
    SetupSync,
    SyncSettings,
    SyncDetails,
    ConnectDevice,
    RecoveryKit,
    Repair,
    History(Uuid),
    RecentlyDeleted,
    SetAside,
    Transfer,
    Approvals,
    Details,
}

pub type Dialogs = Signal<Option<Dialog>>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Selection {
    New,
    Entry(Uuid),
}

/// What the vault view shows: the open vault with this file, or `None` for
/// All Vaults. Provided as context by `VaultView`; the switcher sets it.
pub type Show = Signal<Option<PathBuf>>;

/// A vault picked alone that now opens together with the opener: the notice
/// with Undo. Provided as context by `VaultView`.
#[derive(Clone, PartialEq)]
pub struct Join {
    pub vault: VaultRef,
    /// The active vault before the pick and the one it set, to put back on
    /// Undo while nothing changed it since.
    pub active: Option<(String, String)>,
}

pub type Joined = Signal<Option<Join>>;

/// A row of the entry list.
#[derive(Clone, PartialEq)]
struct Row {
    vault: PathBuf,
    vault_name: String,
    id: Uuid,
    name: String,
    sub: String,
}

/// Unlocked: the vault that was unlocked and those it links. Owns the
/// linked vaults' state, so locking (which unmounts it) drops them; syncs
/// each open vault on its own.
#[component]
pub fn VaultView() -> Element {
    let session: Session = use_context();
    let current: Current = use_context();
    let mut opened: Opened = use_context();
    let mut linked: Linked = use_context();
    // All Vaults when the unlock opened linked vaults too.
    let mut show: Show =
        use_context_provider(|| Signal::new(linked.peek().is_empty().then(|| current.peek().path.clone())));
    let mut adding: Adding = use_context();
    let mut joined: Joined = use_context_provider(|| Signal::new(None));
    let toast = use_toast();
    let scope = current_scope_id();
    let open = move |current, session| Open {
        current,
        session,
        sync: SyncStatus::new_in(scope),
        trigger: SyncTrigger::new_in(scope),
    };
    use_hook(move || opened.set(vec![open(current, session)]));
    // Opened by the unlock, or by linking one later.
    use_effect(move || {
        if linked.read().is_empty() {
            return;
        }
        let new = std::mem::take(&mut *linked.write());
        for (r, v) in new {
            // Open already (linked again after another process unlinked it):
            // the same session and sync, with the vault just opened.
            let already = opened
                .peek()
                .iter()
                .find(|o| same(&o.current.peek().path, &r.path))
                .copied();
            match already {
                Some(mut o) => o.session.set(Some(v)),
                None => opened.write().push(open(
                    Signal::new_in_scope(r, scope),
                    Signal::new_in_scope(Some(v), scope),
                )),
            }
        }
    });
    let add = adding().map(|add| {
        let picked = match &add {
            Add::Walk(_) => None,
            Add::One(v) | Add::New(v) => Some(v.clone()),
        };
        rsx! {
            AddDialog {
                add,
                on_done: move |opened: Option<PathBuf>| {
                    adding.set(None);
                    // A single pick: shown, active, and said once.
                    if let (Some(path), Some(picked)) = (opened, picked.clone()) {
                        let active = make_active(&path).unwrap_or_else(|e| {
                            toast.err(format!("{e:#}"));
                            None
                        });
                        show.set(Some(path.clone()));
                        joined.set(Some(Join {
                            vault: VaultRef { name: picked.name, path },
                            active,
                        }));
                    }
                },
            }
        }
    });
    rsx! {
        // Keyed (a key counts in a list): switching between open vaults
        // starts with a fresh list and no dialog.
        for s in [show()] {
            Pane { key: "{s:?}" }
        }
        {add}
        for o in opened.read().iter().copied() {
            Syncer { key: "{o.current.peek().path.display()}", open: o }
        }
    }
}

/// Gives `children` one open vault as context: its `Session`, `Current`
/// and sync, which every per-vault part reads. Another vault remounts them.
#[component]
fn Scope(open: Open, children: Element) -> Element {
    // A key counts in a list.
    rsx! {
        for o in [open] {
            Provide { key: "{o.current.peek().path.display()}", open: o, {children.clone()} }
        }
    }
}

#[component]
fn Provide(open: Open, children: Element) -> Element {
    use_context_provider(|| open.session);
    use_context_provider(|| open.current);
    use_context_provider(|| open.sync);
    use_context_provider(|| open.trigger);
    children
}

/// Searchable entry list on the left, editor on the right: of one open
/// vault, or of all of them.
#[component]
fn Pane() -> Element {
    let opened: Opened = use_context();
    let locker = use_locker();
    let icons: Icons = use_context();
    let show: Show = use_context();
    let stale: Stale = use_context();
    let mut joined: Joined = use_context();
    let current: Current = use_context();
    let toast: crate::ui::Toast = use_context();
    let linker = use_linker();
    let opener = current.read().name.clone();
    let mut query = use_signal(String::new);
    let mut selected = use_signal(|| None::<Selection>);
    let mut editing = use_signal(|| false);
    // All Vaults: the vault of the selected entry, or the one a new entry goes to.
    let mut vault = use_signal(|| None::<PathBuf>);
    // Unmounted with the pane: locking or switching closes any dialog.
    let mut dialogs: Dialogs = use_context_provider(|| Signal::new(None));
    let mut links = use_signal(|| None::<Option<VaultRef>>);
    // The vault of the selection closed (unlinked): the selection goes with
    // it, never over to another vault.
    let gone = use_memo(move || vault().is_some_and(|p| !opened.read().iter().any(|o| o.current.peek().path == p)));
    use_effect(move || {
        if gone() {
            vault.set(None);
            selected.set(None);
            editing.set(false);
            dialogs.set(None);
        }
    });

    let rows = use_memo(move || {
        let q = query().to_lowercase();
        let show = show();
        let mut rows = Vec::new();
        for o in opened.read().iter() {
            let r = o.current.read();
            if show.as_ref().is_some_and(|p| *p != r.path) {
                continue;
            }
            let guard = o.session.read();
            rows.extend(
                guard
                    .iter()
                    .flat_map(|v| v.entries())
                    .filter(|e| {
                        q.is_empty()
                            || e.name.to_lowercase().contains(&q)
                            || e.username.to_lowercase().contains(&q)
                            || e.url.as_deref().is_some_and(|u| u.to_lowercase().contains(&q))
                    })
                    // Subtitle: the username, else the site, so rows never show a blank line.
                    .map(|e| Row {
                        vault: r.path.clone(),
                        vault_name: r.name.clone(),
                        id: e.id,
                        name: e.name.clone(),
                        sub: if e.username.is_empty() {
                            e.url.as_deref().map(host).unwrap_or_default()
                        } else {
                            e.username.clone()
                        },
                    }),
            );
        }
        rows.sort_by_key(|r| r.name.to_lowercase());
        rows
    });

    let all = show.read().is_none();
    let list = opened.read().clone();
    let want = show().or(vault());
    let Some(shown) = list
        .iter()
        .find(|o| want.as_ref() == Some(&o.current.peek().path))
        .or(list.first())
        .copied()
    else {
        return rsx! {};
    };
    let shown_path = shown.current.read().path.clone();
    // Each open vault's icon, looked up once per render, not per row.
    let vault_icons: Vec<(PathBuf, vaults::Icon)> = list
        .iter()
        .map(|o| {
            let path = o.current.peek().path.clone();
            let icon = icon_of(&icons.read(), &path);
            (path, icon)
        })
        .collect();
    let count = rows.read().len();
    let total: usize = list
        .iter()
        .filter(|o| all || o.current.peek().path == shown_path)
        .map(|o| o.session.read().as_ref().map_or(0, |v| v.entries().len()))
        .sum();
    let set_aside = shown
        .session
        .read()
        .as_ref()
        .and_then(|v| v.set_aside_entries().ok())
        .map_or(0, |l| l.len());
    let synced = shown.session.read().as_ref().is_some_and(|v| v.sync_config().is_some());
    // Until the effect above clears it.
    let selection = selected().filter(|_| !gone());
    rsx! {
        div { class: "grid grid-cols-[280px_1fr] h-screen",
            aside { class: "flex flex-col min-h-0 bg-base-200 border-r border-base-300",
                div { class: "px-3 pt-3", VaultSwitcher {} }
                div { class: "flex gap-2 p-3",
                    input {
                        class: "input input-sm flex-1",
                        id: "vault-search",
                        r#type: "search",
                        title: "Enter opens the first result. ↓ moves to the list.",
                        onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                        onkeydown: move |e| {
                            if editing() { return; }
                            match e.key() {
                                Key::Enter => {
                                    if let Some(first) = rows.read().first() {
                                        vault.set(Some(first.vault.clone()));
                                        selected.set(Some(Selection::Entry(first.id)));
                                    }
                                }
                                Key::ArrowDown => {
                                    e.prevent_default();
                                    document::eval("document.querySelector('#vault-results button')?.focus()");
                                }
                                _ => {}
                            }
                        },
                        placeholder: "Search",
                        value: query(),
                        oninput: move |e| query.set(e.value()),
                    }
                    if all {
                        // Which vault first: a new entry belongs to one.
                        Menu { id: "new-entry", title: "New entry", icon: PLUS,
                            p { class: "px-3 py-1 text-xs text-base-content/60", "New entry in" }
                            for o in list.iter().copied() {
                                button {
                                    key: "{o.current.peek().path.display()}",
                                    class: MENU_ITEM,
                                    role: "menuitem",
                                    onclick: move |_| {
                                        vault.set(Some(o.current.peek().path.clone()));
                                        selected.set(Some(Selection::New));
                                        editing.set(true);
                                    },
                                    "{o.current.read().name}"
                                }
                            }
                        }
                    } else {
                        button {
                            class: "btn btn-sm btn-square",
                            title: "New entry",
                            onclick: move |_| {
                                selected.set(Some(Selection::New));
                                editing.set(true);
                            },
                            Icon { d: PLUS }
                        }
                    }
                }
                ul { id: "vault-results", class: "flex-1 overflow-y-auto px-2 pb-2 flex flex-col gap-0.5",
                    onkeydown: move |e| {
                        let focus = match e.key() {
                            Key::ArrowUp => "const prev = document.activeElement.closest('li')?.previousElementSibling;
                                (prev?.querySelector('button') ?? document.getElementById('vault-search')).focus();",
                            Key::ArrowDown => "document.activeElement.closest('li')?.nextElementSibling?.querySelector('button')?.focus();",
                            _ => return,
                        };
                        e.prevent_default();
                        document::eval(focus);
                    },
                    if count == 0 {
                        li { class: "px-3 py-6 text-center text-sm text-base-content/60",
                            if query().is_empty() { "No entries yet" } else { "No matches" }
                        }
                    }
                    for Row { vault: path, vault_name, id, name, sub } in rows.read().iter().cloned() {
                        li { key: "{path.display()}/{id}",
                            button {
                                class: if selection == Some(Selection::Entry(id)) && path == shown_path { "nav-link active flex items-center gap-3 w-full text-left" } else { "nav-link flex items-center gap-3 w-full text-left" },
                                onclick: move |_| {
                                    vault.set(Some(path.clone()));
                                    selected.set(Some(Selection::Entry(id)));
                                    editing.set(false);
                                },
                                Avatar { name: name.clone() }
                                span { class: "grid min-w-0 flex-1",
                                    span { class: "text-sm font-medium truncate", "{name}" }
                                    span { class: "text-xs text-base-content/70 truncate", "{sub}" }
                                }
                                if all {
                                    VaultIcon {
                                        name: vault_name,
                                        icon: vault_icons.iter().find(|(p, _)| *p == path).map(|(_, i)| i.clone()).unwrap_or_default(),
                                        label: true,
                                    }
                                }
                            }
                        }
                    }
                }
                for s in stale.read().iter().cloned() {
                    div { key: "{s.path.display()}", class: "flex items-center gap-2 px-3 py-1 text-xs text-base-content/60",
                        span { class: "flex-1 truncate", "“{s.name}” didn't open" }
                        button { class: "btn btn-ghost btn-xs", onclick: move |_| links.set(Some(Some(s.clone()))), "Link again" }
                    }
                }
                if let Some(j) = joined() {
                    div { class: "flex items-center gap-2 px-3 py-1 text-xs text-base-content/60",
                        span { class: "flex-1", "“{j.vault.name}” now opens together with “{opener}”" }
                        button { class: "btn btn-ghost btn-xs",
                            onclick: move |_| match linker.keep_apart(&j.vault.path) {
                                Ok(()) => {
                                    // The active vault back, unless changed since.
                                    if let Some((before, set)) = &j.active {
                                        let _ = vaults::set_active_if(set, before);
                                    }
                                    joined.set(None);
                                }
                                Err(e) => toast.err(format!("{e:#}")),
                            },
                            "Undo"
                        }
                    }
                }
                if !all {
                    Scope { open: shown, StatusLine {} }
                }
                div { class: "flex items-center justify-between px-3 py-2 border-t border-base-300 text-xs text-base-content/60",
                    span {
                        if !query().is_empty() { "{count} of {total}" } else if count == 1 { "1 entry" } else { "{count} entries" }
                    }
                    div { class: "flex items-center gap-1",
                        Menu { id: "vault-menu", title: "More", up: true,
                            if !all {
                                if synced {
                                    button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::ConnectDevice)), "Connect a device…" }
                                    button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::SyncSettings)), "Sync settings and devices…" }
                                } else {
                                    button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::SetupSync)), "Set up sync…" }
                                }
                                div { class: "border-t border-base-300 my-1" }
                                button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::Transfer)), "Import, backup and export…" }
                                button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::RecentlyDeleted)), "Recently deleted…" }
                                if set_aside > 0 {
                                    button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::SetAside)), "Set aside ({set_aside})…" }
                                }
                                if cfg!(target_os = "macos") {
                                    div { class: "border-t border-base-300 my-1" }
                                    button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::Approvals)), "Approvals…" }
                                }
                                div { class: "border-t border-base-300 my-1" }
                                button { class: MENU_ITEM, role: "menuitem", onclick: move |_| dialogs.set(Some(Dialog::Details)), "Vault details…" }
                            }
                            button { class: MENU_ITEM, role: "menuitem", onclick: move |_| links.set(Some(None)), "Link another vault…" }
                        }
                        button { class: "btn btn-ghost btn-xs", title: "Lock Riegel", onclick: move |_| locker.lock_all(),
                            Icon { d: LOCK }
                            "Lock"
                        }
                    }
                }
            }
            main { class: "flex flex-col min-h-0",
                Scope { open: shown,
                    if !all {
                        Banner {}
                    }
                    div { class: "flex-1 min-h-0 overflow-y-auto",
                        // Keyed so switching entries remounts with fresh state.
                        match selection {
                            Some(Selection::Entry(id)) if !editing() => rsx! {
                                Detail { key: "{id}", id, on_edit: move |_| editing.set(true) }
                            },
                            Some(sel) => rsx! {
                                Editor {
                                    key: "{sel:?}",
                                    selection: sel,
                                    on_change: move |s| {
                                        selected.set(s);
                                        editing.set(false);
                                    },
                                }
                            },
                            None => rsx! {},
                        }
                        if selection.is_none() && !all && total == 0 {
                            div { class: "max-w-md mx-auto p-6 flex flex-col gap-4",
                                div {
                                    h2 { class: "font-serif text-2xl", "Your vault is ready" }
                                    p { class: "text-sm text-base-content/70 mt-1", "Add your first login or bring your passwords over." }
                                }
                                div { class: "flex gap-2",
                                    button { class: "btn btn-primary btn-sm",
                                        onclick: move |_| {
                                            selected.set(Some(Selection::New));
                                            editing.set(true);
                                        },
                                        "Add a login"
                                    }
                                    button { class: "btn btn-sm", onclick: move |_| dialogs.set(Some(Dialog::Transfer)), "Import logins…" }
                                }
                                if cfg!(target_os = "macos") {
                                    div { class: "card card-border p-4 gap-2",
                                        h3 { class: "font-medium", "Use Riegel in Safari and Mac apps" }
                                        p { class: "text-sm text-base-content/70",
                                            "Enable Touch ID in the signed app, then turn on Riegel in System Settings → General → AutoFill & Passwords."
                                        }
                                        button { class: "btn btn-sm", onclick: move |_| dialogs.set(Some(Dialog::Approvals)), "Set up Touch ID…" }
                                    }
                                }
                                if !synced {
                                    button { class: "btn btn-ghost btn-sm", onclick: move |_| dialogs.set(Some(Dialog::SetupSync)), "Set up sync…" }
                                }
                            }
                        } else if selection.is_none() {
                            div { class: "h-full grid place-items-center p-8",
                                div { class: "empty-state px-10 py-8 text-center max-w-sm",
                                    p { class: "font-medium", "No entry selected" }
                                    p { class: "text-sm text-base-content/60 mt-1",
                                        if total == 0 { "Press + to add your first login." } else { "Pick one on the left, or press + to add one." }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(relink) = links() {
                LinksDialog { relink, on_close: move |_| links.set(None) }
            }
            // In the vault the dialog belongs to.
            Scope { open: shown,
                match dialogs().filter(|_| !gone()) {
                    Some(Dialog::SetupSync) => rsx! { SetupSync {} },
                    Some(Dialog::SyncSettings) => rsx! { SyncSettings {} },
                    Some(Dialog::SyncDetails) => rsx! { Details {} },
                    Some(Dialog::ConnectDevice) => rsx! { ConnectDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::RecoveryKit) => rsx! { RecoveryKitDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::Repair) => rsx! { RepairDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::History(entry)) => rsx! { HistoryDialog { key: "{entry}", entry, on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::RecentlyDeleted) => rsx! { RecentlyDeletedDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::SetAside) => rsx! { SetAsideDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::Transfer) => rsx! { crate::transfer::TransferDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::Approvals) => rsx! { ApprovalsDialog { on_close: move |_| dialogs.set(None) } },
                    Some(Dialog::Details) => rsx! { DetailsDialog { on_close: move |_| dialogs.set(None) } },
                    None => rsx! {},
                }
            }
            ToastView {}
        }
    }
}
