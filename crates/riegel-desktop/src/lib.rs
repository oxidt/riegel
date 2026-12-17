//! Desktop vault manager (Dioxus). Launched by `riegel` without arguments.

mod agent_settings;
mod approvals;
mod clipboard;
mod connect_device;
mod detail;
#[cfg(debug_assertions)]
mod dev;
mod devices;
mod editor;
mod history;
mod links;
#[cfg(target_os = "macos")]
mod menu_bar;
mod switcher;
mod sync;
mod sync_settings;
mod sync_setup;
mod sync_status;
mod transfer;
mod ui;
mod unlock;
#[cfg(target_os = "macos")]
mod updates;
mod vault_icon;
mod vault_view;

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use dioxus::desktop::muda::{Menu, PredefinedMenuItem, Submenu};
use dioxus::desktop::{Config, LogicalSize, WindowBuilder, WindowCloseBehaviour};
use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_platform::lock::{self, Generation, IDLE_LOCK};
use riegel_platform::paths;
use riegel_platform::store::VaultStore;
use riegel_platform::vaults::{self, VaultRef};

/// oxidt-ui theme + used Tailwind classes, built by `css.sh`.
const STYLE: &str = include_str!("../assets/app.css");

/// An unlocked vault, or `None` while locked. Provided as context: at the
/// root the vault that was unlocked, inside the vault view the open vault a
/// part works on (see [`Open`]).
pub(crate) type Session = Signal<Option<Vault>>;

/// Where a [`Session`]'s vault lives, as context next to it. At the root:
/// the vault to unlock or unlocked; the switcher changes it, and with it
/// the active vault for CLI and browser.
pub(crate) type Current = Signal<VaultRef>;

/// One open vault: its file, contents and sync.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Open {
    pub current: Current,
    pub session: Session,
    pub sync: sync::SyncStatus,
    pub trigger: sync::SyncTrigger,
}

/// Every open vault: the unlocked one first, then those it links. Provided
/// as context at the root, so that locking reaches them all.
pub(crate) type Opened = Signal<Vec<Open>>;

/// Vaults the last unlock or link opened, until the vault view takes them
/// into [`Opened`]; and the links that did not open. Root contexts.
pub(crate) type Linked = Signal<Vec<(VaultRef, Vault)>>;
pub(crate) type Stale = Signal<Vec<VaultRef>>;

/// The sessions of dialogs that unlock a vault to link it, while open: a
/// vault unlocked there and not linked yet. Root context.
pub(crate) type Pending = Signal<Vec<Session>>;

/// Opening vaults in addition to the opener (see `links::AddDialog`).
#[derive(Clone, PartialEq)]
pub(crate) enum Add {
    /// All Vaults: the vaults not open yet, one after the other.
    Walk(Vec<VaultRef>),
    /// One registered vault, picked in the switcher.
    One(VaultRef),
    /// A new vault, created and registered there.
    New(VaultRef),
}

/// The [`Add`] under way. Root context, so that locking ends it.
pub(crate) type Adding = Signal<Option<Add>>;

/// Puts `vault`, read off the UI thread after a change, into `session`
/// only while the session still holds the vault it came from (same key):
/// after Lock (no session) or a switch, a result that finishes later is
/// dropped instead of opening the vault again. Whether it was taken.
pub(crate) fn refresh(mut session: Session, key: &riegel_core::VaultKey, vault: Vault) -> bool {
    let same = session.peek().as_ref().is_some_and(|v| v.key() == key);
    if same {
        session.set(Some(vault));
    }
    same
}

/// What locking closes. All root contexts.
#[derive(Clone, Copy)]
pub(crate) struct Locker {
    pub session: Session,
    pub opened: Opened,
    pub linked: Linked,
    pub pending: Pending,
    pub adding: Adding,
}

pub(crate) fn use_locker() -> Locker {
    Locker {
        session: use_context(),
        opened: use_context(),
        linked: use_context(),
        pending: use_context(),
        adding: use_context(),
    }
}

impl Locker {
    pub fn lock_all(self) {
        self.lock();
        if let Err(e) = lock::broadcast() {
            rfd::MessageDialog::new()
                .set_title("Desktop locked")
                .set_description(format!("Could not notify browsers. Lock each browser separately. {e}"))
                .show();
        }
    }

    /// Closes every open vault right away, without waiting for a render:
    /// also those an unlock opened that the vault view has not taken yet
    /// and those unlocked in a dialog and not linked yet; and ends adding.
    pub fn lock(self) {
        clipboard::clear();
        let Self {
            session,
            mut opened,
            mut linked,
            mut pending,
            mut adding,
        } = self;
        if !linked.peek().is_empty() {
            linked.write().clear();
        }
        if adding.peek().is_some() {
            adding.set(None);
        }
        let dialogs = std::mem::take(&mut *pending.write());
        let open = std::mem::take(&mut *opened.write());
        for mut s in open.iter().map(|o| o.session).chain(dialogs).chain([session]) {
            if s.peek().is_some() {
                s.set(None);
            }
        }
    }
}

/// Store for the current vault, not whatever is active right now: the CLI
/// may switch the active vault while this app has another one open.
pub(crate) fn store(current: Current) -> VaultStore {
    VaultStore::at(current.peek().path.clone())
}

/// The vault whose unlock screen the app shows first: the one `RIEGEL_VAULT`
/// names if set, else the one it unlocked directly last time (see
/// [`vaults::opener`]).
fn initial_vault() -> VaultRef {
    if std::env::var_os("RIEGEL_VAULT").is_none()
        && let Ok(opener) = vaults::opener()
    {
        return opener;
    }
    let active = vaults::active().ok();
    match (paths::vault().ok(), active) {
        (Some(path), Some(a)) if a.path == path => a,
        // `RIEGEL_VAULT` points somewhere else.
        (Some(path), _) => {
            let name = path
                .file_stem()
                .map_or("Vault".into(), |s| s.to_string_lossy().into_owned());
            VaultRef { name, path }
        }
        (None, Some(a)) => a,
        (None, None) => VaultRef {
            name: "Vault".into(),
            path: Default::default(),
        },
    }
}

const LOGIN_WIDTH: f64 = 384.0;

type Broker = fn(&riegel_core::BrokerRequest) -> Result<String, (i32, &'static str)>;

pub fn launch(#[cfg(target_os = "macos")] broker: Broker) {
    #[cfg(target_os = "macos")]
    lock::mac::observe();
    #[allow(unused_mut)]
    let mut size = (LOGIN_WIDTH, 280.0);
    #[cfg(debug_assertions)]
    if let Some(dev) = dev::window_size() {
        size = dev;
    }
    let window = WindowBuilder::new()
        .with_title("Riegel")
        .with_inner_size(LogicalSize::new(size.0, size.1));
    let mut config = Config::new()
        .with_window(window)
        .with_menu(cfg!(target_os = "macos").then(menu));
    // macOS: closing the window hides it; the app stays in the menu bar.
    if cfg!(target_os = "macos") {
        config = config
            .with_close_behaviour(WindowCloseBehaviour::WindowHides)
            // A click on the menu bar icon opens its menu, nothing else.
            .with_tray_icon_show_window_on_click(false);
    }
    let builder = dioxus::LaunchBuilder::desktop().with_cfg(config);
    #[cfg(target_os = "macos")]
    let builder = builder.with_context(broker);
    builder.launch(App);
}

/// macOS only (Windows has no app menu bar): App + Edit menus. The Edit menu is not decoration: on macOS the
/// webview gets ⌘C/⌘V/⌘X/⌘A from its items, so without it paste doesn't work.
fn menu() -> Menu {
    let app = Submenu::with_items(
        "Riegel",
        true,
        &[
            &PredefinedMenuItem::hide(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::quit(None),
        ],
    );
    let app = app.expect("app menu");
    #[cfg(target_os = "macos")]
    {
        use dioxus::desktop::muda::MenuItem;
        app.insert(&MenuItem::with_id("browsers", "Connect Browsers…", true, None), 0)
            .expect("browser menu");
        if updates::configured() {
            app.insert(&MenuItem::with_id("updates", "Check for Updates…", true, None), 0)
                .expect("update menu");
        }
    }
    let edit = Submenu::with_items(
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(None),
            &PredefinedMenuItem::redo(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::cut(None),
            &PredefinedMenuItem::copy(None),
            &PredefinedMenuItem::paste(None),
            &PredefinedMenuItem::select_all(None),
        ],
    );
    Menu::with_items(&[&app, &edit.expect("edit menu")]).expect("menu bar")
}

// Keep the vault's user-selected size while the login form fits its contents.
fn use_login_window(session: Session) -> Signal<u32> {
    let window = dioxus::desktop::use_window();
    let unlocked = use_memo(move || session.read().is_some());
    let mut height = use_signal(|| 0u32);
    let mut saved = use_signal(|| Some(LogicalSize::new(920.0, 620.0)));
    use_effect(move || {
        #[cfg(debug_assertions)]
        if dev::window_size().is_some() {
            return;
        }
        let open = unlocked();
        if window.fullscreen().is_some() || (!open && height() == 0) {
            return;
        }

        let scale = window.scale_factor();
        // On macOS Tao's inner_size can still reflect the initial view after a resize.
        let size = window
            .webview
            .bounds()
            .map(|b| b.size.to_logical::<f64>(scale))
            .unwrap_or_else(|_| window.inner_size().to_logical(scale));
        let target = if open {
            height.set(0);
            let Some(vault) = saved.write().take() else { return };
            vault
        } else {
            if saved.peek().is_none() {
                saved.set(Some(size));
            }
            LogicalSize::new(LOGIN_WIDTH, f64::from(height()))
        };

        if size == target {
            return;
        }
        // Expand around the login window, keeping the vault on its screen.
        let position = window
            .outer_position()
            .ok()
            .zip(window.current_monitor())
            .map(|(pos, screen)| {
                let mut pos = pos.to_logical::<f64>(scale);
                let origin = screen.position().to_logical::<f64>(scale);
                let bounds = screen.size().to_logical::<f64>(scale);
                let chrome = window.outer_size().to_logical::<f64>(scale).height - size.height;
                pos.x = (pos.x + (size.width - target.width) / 2.0)
                    .clamp(origin.x, origin.x + (bounds.width - target.width).max(0.0));
                pos.y = (pos.y + (size.height - target.height) / 2.0)
                    .clamp(origin.y, origin.y + (bounds.height - target.height - chrome).max(0.0));
                pos
            });
        window.set_resizable(open);
        window.set_min_inner_size(open.then(|| LogicalSize::new(640.0, 420.0)));
        window.set_inner_size(target);
        if let Some(pos) = position {
            window.set_outer_position(pos);
        }
    });
    height
}

#[component]
fn App() -> Element {
    let session: Session = use_context_provider(|| Signal::new(None));
    let mut login_height = use_login_window(session);
    let current: Current = use_context_provider(|| Signal::new(initial_vault()));
    let opened: Opened = use_context_provider(|| Signal::new(Vec::new()));
    let linked: Linked = use_context_provider(|| Signal::new(Vec::new()));
    let _: Stale = use_context_provider(|| Signal::new(Vec::new()));
    let pending: Pending = use_context_provider(|| Signal::new(Vec::new()));
    let adding: Adding = use_context_provider(|| Signal::new(None));
    let _: vault_icon::Icons = use_context_provider(|| Signal::new(vault_icon::load()));
    let locker = Locker {
        session,
        opened,
        linked,
        pending,
        adding,
    };
    // Not a signal: updating it on every keypress must not re-render.
    let last_active = use_hook(|| Rc::new(Cell::new(Instant::now())));
    #[cfg(debug_assertions)]
    use_hook(dev::run_script);
    #[cfg(target_os = "macos")]
    menu_bar::use_menu_bar(locker);

    // Dioxus tasks can pause while the webview is hidden. A native redraw
    // wakes the event loop even then, without polling the UI on every tick.
    let mut revision = use_signal(|| 0u64);
    let redraw = dioxus::desktop::use_window().window.clone();
    let generation = use_hook(|| Rc::new(Cell::new(Generation::current().ok())));
    let initial = generation.get();
    use_hook(move || {
        let redraw = std::sync::Arc::downgrade(&redraw);
        std::thread::spawn(move || {
            let mut seen = initial;
            let mut last = Instant::now();
            loop {
                std::thread::sleep(lock::POLL);
                let Some(window) = redraw.upgrade() else { break };
                let now = Generation::current().ok();
                if now != seen || last.elapsed() >= Duration::from_secs(5) {
                    seen = now;
                    last = Instant::now();
                    window.request_redraw();
                }
            }
        });
    });
    let watcher = last_active.clone();
    dioxus::desktop::use_wry_event_handler(move |event, _| {
        if !matches!(event, dioxus::desktop::tao::event::Event::RedrawRequested(_)) {
            return;
        }
        let now = Generation::current().ok();
        if generation.replace(now) != now {
            locker.lock();
            // Cancel pending unlocks and wipe a partly filled form, too.
            revision += 1;
        } else if session.peek().is_some() && (now.is_none() || watcher.get().elapsed() >= IDLE_LOCK) {
            locker.lock();
        }
    });

    // Locking (button or idle) also wipes a password we left on the clipboard,
    // and closes the linked vaults whatever set the session to `None`.
    let unlocked = use_memo(move || session.read().is_some());
    let clock = last_active.clone();
    use_effect(move || {
        if unlocked() {
            clock.set(Instant::now());
        } else {
            locker.lock();
        }
    });

    let touch = move || last_active.set(Instant::now());
    let touch2 = touch.clone();
    rsx! {
        style { {STYLE} }
        div { class: "h-screen bg-base-100 text-base-content",
            onkeydown: move |_| touch(),
            onmousedown: move |_| touch2(),
            if session.read().is_some() {
                vault_view::VaultView {}
            } else {
                div { class: "min-h-screen flex items-center justify-center",
                    div {
                        class: "w-full max-w-sm min-w-0 px-6 pt-5 pb-6",
                        onresize: move |event| {
                            if let Ok(size) = event.get_border_box_size() {
                                let height = size.height.ceil() as u32;
                                if *login_height.peek() != height {
                                    login_height.set(height);
                                }
                            }
                        },
                        // Dioxus tracks keys on list items. Remount to clear the
                        // password and reload unlock methods on a vault switch.
                        for path in [current.read().path.clone()] {
                            unlock::Unlock { key: "{path.display()}-{revision}" }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riegel_core::KdfParams;

    /// A save that finishes after Lock (or after the window moved to
    /// another vault) never puts a vault back into the session.
    #[test]
    fn a_result_that_finishes_after_lock_does_not_open_the_vault_again() {
        let dom = VirtualDom::new(|| rsx! {});
        dom.in_runtime(|| {
            let vault = Vault::create("pw", KdfParams::with_costs(8, 1, 1)).unwrap();
            let key = vault.key().clone();
            let mut session: Session = Signal::new_in_scope(Some(vault.clone()), ScopeId::ROOT);
            assert!(refresh(session, &key, vault.clone()), "still open: taken");
            session.set(None);
            assert!(!refresh(session, &key, vault.clone()));
            assert!(session.peek().is_none(), "locked stays locked");
            let other = Vault::create("pw", KdfParams::with_costs(8, 1, 1)).unwrap();
            session.set(Some(other));
            assert!(!refresh(session, &key, vault));
            assert!(
                session.peek().as_ref().is_some_and(|v| *v.key() != key),
                "the other vault stays"
            );
        });
    }
}
