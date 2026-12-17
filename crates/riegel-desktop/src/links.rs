//! Linked vaults: the vault unlocked directly (the opener) holds the local
//! keys of other vaults on this Mac, and unlocking it opens them too. Only
//! this app follows links, one level deep (see [`riegel_core::Link`]).

use std::path::{Path, PathBuf};

use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_platform::vaults::{self, VaultRef};

use crate::ui::{Modal, Toast};
use crate::unlock::Unlock;
use crate::vault_icon::{Icons, VaultIcon, icon_of};
use crate::vault_view::Show;
use crate::{Add, Current, Linked, Opened, Pending, Session, Stale, store};

/// The vaults `vault` (the file at `path`) links, opened with their stored
/// keys, and the links that did not open (file gone, or its key rotated).
pub fn open(path: &Path, vault: &Vault) -> (Vec<(VaultRef, Vault)>, Vec<VaultRef>) {
    let own = canonical(path);
    let (mut opened, mut stale) = (Vec::new(), Vec::new());
    for (path, result) in vault.open_links() {
        if path == own {
            continue;
        }
        match result {
            Ok(v) => opened.push((vault_ref(&path), v)),
            Err(_) => stale.push(vault_ref(&path)),
        }
    }
    (opened, stale)
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

/// Whether `a` and `b` name the same file (through symlinks too).
pub fn same(a: &Path, b: &Path) -> bool {
    a == b || canonical(a) == canonical(b)
}

/// The linked vault at `path` (the path the link holds, used for every read
/// and write, so a registered symlink stays a symlink), with the name it is
/// registered under, else the file's.
fn vault_ref(path: &Path) -> VaultRef {
    let name = vaults::list()
        .unwrap_or_default()
        .into_iter()
        .find(|v| canonical(&v.path) == path)
        .map_or_else(|| name_of_file(path), |v| v.name);
    VaultRef {
        name,
        path: path.to_owned(),
    }
}

/// `…/family.json` → `family`.
pub fn name_of_file(path: &Path) -> String {
    path.file_stem()
        .map_or("Vault".into(), |s| s.to_string_lossy().into_owned())
}

/// Links into and keeps apart from the opener (the root `Session` and
/// `Current`), and opens or closes here to match. Only inside the vault view.
#[derive(Clone, Copy)]
pub struct Linker {
    session: Session,
    current: Current,
    opened: Opened,
    linked: Linked,
    stale: Stale,
    show: Show,
}

pub fn use_linker() -> Linker {
    Linker {
        session: use_context(),
        current: use_context(),
        opened: use_context(),
        linked: use_context(),
        stale: use_context(),
        show: use_context(),
    }
}

impl Linker {
    /// Links `vault`, just unlocked at `target`, and opens it here. Returns
    /// the path it is open at. With `unless_apart` (the walk-through), a
    /// vault kept apart meanwhile, as the opener's file says under its lock
    /// (another window may have skipped it), is not linked: `None`.
    pub fn link(mut self, target: VaultRef, vault: Vault, unless_apart: bool) -> anyhow::Result<Option<PathBuf>> {
        let path = canonical(&target.path);
        let mut guard = self.session.write();
        let Some(main) = guard.as_mut() else {
            anyhow::bail!("locked");
        };
        let result = store(self.current).modify(main, |v| {
            if unless_apart && v.kept_apart().iter().any(|p| same(p, &path)) {
                return Ok(false);
            }
            v.link(path.clone(), vault.key())?;
            Ok(true)
        });
        drop(guard);
        if !result? {
            return Ok(None);
        }
        self.stale.write().retain(|s| canonical(&s.path) != path);
        let open = VaultRef {
            name: target.name,
            path: path.clone(),
        };
        self.linked.write().push((open, vault));
        Ok(Some(path))
    }

    /// Unlinks the vault at `path` (if linked), keeps it out of All Vaults,
    /// and closes it here: what is open is what the opener links. By its
    /// file, whichever name `path` uses (links are stored canonical).
    pub fn keep_apart(mut self, path: &Path) -> anyhow::Result<()> {
        let path = &canonical(path);
        let mut guard = self.session.write();
        let Some(main) = guard.as_mut() else {
            anyhow::bail!("locked");
        };
        let result = store(self.current).modify(main, |v| Ok(v.keep_apart(path)?));
        drop(guard);
        result?;
        let is_it = |p: &Path| canonical(p) == *path;
        // Also one linked a moment ago and not open yet.
        if self.linked.peek().iter().any(|(r, _)| is_it(&r.path)) {
            self.linked.write().retain(|(r, _)| !is_it(&r.path));
        }
        let gone: Vec<_> = self
            .opened
            .peek()
            .iter()
            .filter(|o| is_it(&o.current.peek().path))
            .map(|o| o.session)
            .collect();
        if !gone.is_empty() {
            self.opened.write().retain(|o| !is_it(&o.current.peek().path));
        }
        for mut s in gone {
            s.set(None);
        }
        self.stale.write().retain(|s| !is_it(&s.path));
        if self.show.peek().as_deref().is_some_and(is_it) {
            self.show.set(Some(self.current.peek().path.clone()));
        }
        Ok(())
    }
}

/// What All Vaults asks to add: registered vaults with a file that are
/// neither open nor kept apart by the opener (the root `session`), each
/// file once (a vault may be registered under two names, e.g. a symlink).
pub fn to_ask(session: Session, opened: Opened) -> Vec<VaultRef> {
    let apart = session.peek().as_ref().map(Vault::kept_apart).unwrap_or_default();
    let opened = opened.peek();
    let mut seen = Vec::new();
    vaults::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.path.exists())
        .filter(|v| !opened.iter().any(|o| same(&o.current.peek().path, &v.path)))
        .filter(|v| !apart.iter().any(|p| same(p, &v.path)))
        .filter(|v| {
            let file = canonical(&v.path);
            !seen.contains(&file) && {
                seen.push(file);
                true
            }
        })
        .collect()
}

/// Makes the registered vault with the file `path` active for the CLI and
/// the browser: the names active before and now. `None` for a vault that
/// isn't registered (it can't be made active).
pub fn make_active(path: &Path) -> anyhow::Result<Option<(String, String)>> {
    let Some(v) = vaults::list()?.into_iter().find(|v| same(&v.path, path)) else {
        return Ok(None);
    };
    let before = vaults::active()?.name;
    vaults::set_active(&v.name)?;
    Ok(Some((before, v.name)))
}

/// Lists the vaults the opener links, with Unlink (which also keeps them
/// apart), and the other registered vaults, with Link…, which asks for that
/// vault's own unlock once. `relink` starts with that vault's unlock (a
/// stale link).
#[component]
pub fn LinksDialog(relink: Option<VaultRef>, on_close: EventHandler<()>) -> Element {
    let session: Session = use_context();
    let current: Current = use_context();
    let stale: Stale = use_context();
    let linker = use_linker();
    let toast: Toast = use_context();
    let mut linking = use_signal(|| relink);
    let mut error = use_signal(|| None::<String>);

    let main = current.read().clone();
    let links: Vec<(PathBuf, VaultRef)> = session
        .read()
        .iter()
        .flat_map(|v| v.links())
        .map(|l| (l.path.clone(), vault_ref(&l.path)))
        .collect();
    let others: Vec<VaultRef> = vaults::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.path.exists() && canonical(&v.path) != canonical(&main.path))
        .filter(|v| !links.iter().any(|(p, _)| *p == canonical(&v.path)))
        .collect();
    let stale_now = stale.read().clone();

    let link = move |vault: Vault| {
        let Some(target) = linking.peek().clone() else { return };
        // Linking here is explicit: it also links a vault kept apart.
        match linker.link(target, vault, false) {
            Ok(_) => {
                linking.set(None);
                error.set(None);
                toast.ok("Linked");
            }
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };

    let mut unlink = move |path: PathBuf| match linker.keep_apart(&path) {
        Ok(()) => toast.ok("Unlinked"),
        Err(e) => error.set(Some(format!("{e:#}"))),
    };

    rsx! {
        Modal { label: "Linked vaults", on_close: move |_| on_close.call(()),
            h2 { class: "font-serif text-xl", "Linked vaults" }
            p { class: "text-sm text-base-content/70",
                "Whatever unlocks “{main.name}” on this Mac also opens the vaults it links."
            }
            if let Some(target) = linking() {
                p { class: "text-sm", "Unlock “{target.name}” once to link it." }
                // Keyed (a key counts in a list): another vault, a fresh unlock.
                for t in [target] {
                    LinkUnlock { key: "{t.path.display()}", target: t, on_unlock: link }
                }
                div { class: "flex justify-end",
                    button { class: "btn", onclick: move |_| linking.set(None), "Cancel" }
                }
            } else {
                div { class: "card card-border divide-y divide-base-300 text-sm",
                    if links.is_empty() && others.is_empty() {
                        div { class: "px-4 py-2 text-base-content/60", "No other vaults on this Mac" }
                    }
                    for (path, v) in links {
                        div { key: "{path.display()}", class: "flex items-center gap-3 px-4 py-2",
                            span { class: "flex-1 truncate", title: "{path.display()}", "{v.name}" }
                            if stale_now.iter().any(|s| canonical(&s.path) == path) {
                                button { class: "btn btn-sm", onclick: {
                                    let v = v.clone();
                                    move |_| linking.set(Some(v.clone()))
                                }, "Link again" }
                            }
                            button { class: "btn btn-sm btn-ghost", "aria-label": "Unlink {v.name}", onclick: move |_| unlink(path.clone()), "Unlink" }
                        }
                    }
                    for v in others {
                        div { key: "{v.path.display()}", class: "flex items-center gap-3 px-4 py-2",
                            span { class: "flex-1 truncate text-base-content/70", title: "{v.path.display()}", "{v.name}" }
                            button { class: "btn btn-sm", "aria-label": "Link {v.name}", onclick: {
                                let v = v.clone();
                                move |_| linking.set(Some(v.clone()))
                            }, "Link…" }
                        }
                    }
                }
                div { class: "flex justify-end",
                    button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
        }
    }
}

/// Vaults to open in addition (see [`Add`]), each with its own unlock, and
/// linked silently. The walk-through asks one after the other; Skip keeps
/// a vault apart, Cancel stops asking (those unlocked so far stay linked).
/// A new vault is created here, and registered in the same step, so
/// Cancel, which waits while that runs, never leaves half of it. `on_done`
/// gets the path the last vault opened at, if one did.
#[component]
pub fn AddDialog(add: Add, on_done: EventHandler<Option<PathBuf>>) -> Element {
    let current: Current = use_context();
    let linker = use_linker();
    let icons: Icons = use_context();
    let mut at = use_signal(|| 0usize);
    let mut error = use_signal(|| None::<String>);
    let busy = use_signal(|| false);
    let (queue, walk, new) = match &add {
        Add::Walk(q) => (q.clone(), true, false),
        Add::One(v) => (vec![v.clone()], false, false),
        Add::New(v) => (vec![v.clone()], false, true),
    };
    let Some(target) = queue.get(at()).cloned() else {
        return rsx! {};
    };
    let total = queue.len();
    let last = at() + 1 == total;
    let main = current.read().name.clone();
    let title = if walk {
        format!("Unlock “{}” to add it to All Vaults", target.name)
    } else if new {
        format!("New vault “{}”, opening together with “{main}”", target.name)
    } else {
        format!("Unlock “{}” to open it together with “{main}”", target.name)
    };
    let mut next = move |opened: Option<PathBuf>| {
        error.set(None);
        if !walk || last {
            on_done.call(opened);
        } else {
            at += 1;
        }
    };
    let unlocked = {
        let target = target.clone();
        // Only the walk-through respects a vault kept apart meanwhile.
        move |vault: Vault| match linker.link(target.clone(), vault, walk) {
            Ok(path) => next(path),
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };
    let skip = {
        let target = target.clone();
        move |_| match linker.keep_apart(&target.path) {
            Ok(()) => next(None),
            Err(e) => error.set(Some(format!("{e:#}"))),
        }
    };
    let cancel = move || {
        if !busy() {
            on_done.call(None);
        }
    };
    rsx! {
        Modal { label: "{title}", on_close: move |_| cancel(),
            div { class: "flex items-center gap-3",
                VaultIcon { name: target.name.clone(), icon: icon_of(&icons.read(), &target.path), large: true }
                h2 { class: "font-serif text-xl", "{title}" }
            }
            if walk {
                p { class: "text-sm text-base-content/70", "{at() + 1} of {total}. It then opens whenever “{main}” does." }
            }
            // Keyed (a key counts in a list): the next vault, a fresh unlock.
            for t in [target] {
                LinkUnlock { key: "{t.path.display()}", target: t, on_unlock: unlocked.clone(), create: new, busy }
            }
            div { class: "flex justify-end gap-2",
                button { class: "btn", disabled: busy(), onclick: move |_| cancel(), "Cancel" }
                if walk {
                    button { class: "btn", disabled: busy(), onclick: skip, "Skip" }
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
        }
    }
}

/// `target`'s own unlock screen, inside a dialog: its `Current` and a
/// `Session` of its own, handed to `on_unlock` once it opens. That session
/// is in [`Pending`] while the dialog is open, so locking empties it at
/// once. With `create`, the vault is created and registered (a new vault).
#[component]
fn LinkUnlock(
    target: VaultRef,
    on_unlock: EventHandler<Vault>,
    #[props(default)] create: bool,
    #[props(default)] busy: Option<Signal<bool>>,
) -> Element {
    use_context_provider(|| Signal::new(target));
    let mut session: Session = use_context_provider(|| Signal::new(None));
    let mut pending: Pending = use_context();
    use_hook(move || pending.write().push(session));
    use_drop(move || pending.write().retain(|s| *s != session));
    use_effect(move || {
        if session.read().is_none() {
            return;
        }
        if let Some(vault) = session.write().take() {
            on_unlock.call(vault);
        }
    });
    rsx! {
        Unlock { link: true, create, busy }
    }
}
