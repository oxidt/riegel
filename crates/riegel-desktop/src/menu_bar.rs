//! macOS only: the Riegel icon in the menu bar with Open Riegel, Lock and
//! Quit Riegel. Closing the window only hides it (see `launch`), so the app
//! keeps running here; Open Riegel or a click on the Dock icon brings it back.

use std::rc::Rc;

use dioxus::desktop::tao::event::Event;
use dioxus::desktop::trayicon::menu::{Menu, MenuItem, PredefinedMenuItem};
use dioxus::desktop::trayicon::{Icon, TrayIcon, TrayIconBuilder};
use dioxus::desktop::{icon_from_memory, use_muda_event_handler, use_window, use_wry_event_handler};
use dioxus::prelude::*;

use crate::Locker;

/// Template image (only its alpha counts), rendered by `scripts/icons.sh`.
const ICON: &[u8] = include_bytes!("../assets/menubar.png");

/// Call once from the root component.
pub fn use_menu_bar(locker: Locker) {
    let updater = use_hook(crate::updates::start);
    let window = use_window();
    // Holding the `TrayIcon` keeps the icon; it goes when the app ends.
    let items = use_hook(|| {
        let open = MenuItem::new("Open Riegel", true, None);
        let lock = MenuItem::new("Lock Riegel", true, None);
        let menu = Menu::with_items(&[
            &open,
            &lock,
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::quit(Some("Quit Riegel")),
        ])
        .expect("menu bar menu");
        let tray: TrayIcon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_icon(icon_from_memory::<Icon>(ICON).expect("menu bar icon"))
            .with_icon_as_template(true)
            .with_tooltip("Riegel")
            .build()
            .expect("menu bar icon");
        Rc::new((tray, open, lock))
    });

    let show = use_callback(move |()| {
        window.set_visible(true);
        window.set_minimized(false);
        window.set_focus();
    });
    let shortcut = dioxus::desktop::use_global_shortcut("Cmd+Alt+R", move |state| {
        if state == dioxus::desktop::HotKeyState::Pressed {
            show(());
            document::eval(
                "const s = document.getElementById('vault-search'); if (s && !document.querySelector('[role=dialog]')) { s.focus(); s.select(); }",
            );
        }
    });
    if shortcut.is_ok() {
        items.1.set_text("Open Riegel    ⌘⌥R");
    }
    // Tray and window menus share one muda event handler, set once (a
    // `OnceCell`) by Dioxus for the window menu: our items arrive as muda events.
    use_muda_event_handler(move |e| {
        if e.id().0 == "updates" {
            if let Some(controller) = &updater {
                controller.check();
            }
        } else if e.id().0 == "browsers" {
            connect_browsers();
        } else if e.id() == items.1.id() {
            show(());
        } else if e.id() == items.2.id() {
            locker.lock_all();
        }
    });

    use_wry_event_handler(move |e, _| {
        if matches!(e, Event::Reopen { .. }) {
            show(());
        }
    });
}

fn connect_browsers() {
    use rfd::{MessageButtons, MessageDialog, MessageDialogResult};
    use riegel_platform::install;

    let dialog = || MessageDialog::new().set_title("Connect Browsers");
    if dialog()
        .set_description("Register this copy of Riegel with installed Chromium browsers? This replaces any previous Riegel browser registration. Move Riegel to Applications first.")
        .set_buttons(MessageButtons::OkCancel)
        .show() != MessageDialogResult::Ok
    {
        return;
    }
    let result = match install::install(install::EXTENSION_ID) {
        Ok(files) if files.is_empty() => "Open Chrome, Brave or Edge once, then try again.".to_owned(),
        Ok(_) => "Riegel is registered. Install or reload the Riegel extension in Chrome, Brave or Edge.".to_owned(),
        Err(e) => format!("Could not register Riegel. {e:#}"),
    };
    dialog().set_description(result).show();
}
