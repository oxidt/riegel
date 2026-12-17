//! Small shared pieces: icons, entry avatar, sticky header, toast.

use std::time::Duration;

use dioxus::prelude::*;

// Lucide icon paths (ISC).
pub const COPY: &str = r#"<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>"#;
pub const EYE: &str = r#"<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>"#;
pub const EYE_OFF: &str = r#"<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>"#;
pub const GENERATE: &str = r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#;
pub const MORE: &str =
    r#"<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>"#;
pub const PLUS: &str = r#"<path d="M5 12h14"/><path d="M12 5v14"/>"#;
pub const PENCIL: &str = r#"<path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/><path d="m15 5 4 4"/>"#;
pub const ALERT: &str = r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>"#;
pub const LOCK: &str =
    r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#;

#[component]
pub fn Icon(d: &'static str) -> Element {
    rsx! {
        svg {
            class: "size-4 shrink-0",
            "viewBox": "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "2",
            "stroke-linecap": "round",
            "stroke-linejoin": "round",
            dangerous_inner_html: d,
        }
    }
}

/// First letter of the entry name in a rounded square.
#[component]
pub fn Avatar(name: String, #[props(default)] large: bool) -> Element {
    let initial = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map_or('?', |c| c.to_ascii_uppercase());
    let size = if large { "size-10 text-base" } else { "size-8 text-sm" };
    rsx! {
        span { class: "grid place-items-center shrink-0 rounded-lg bg-base-300 font-medium {size}", "{initial}" }
    }
}

/// `https://github.com/login` → `github.com`.
pub fn host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or(rest).to_string()
}

/// Sticky entry header: avatar, title, subtitle, actions on the right.
#[component]
pub fn Header(title: String, subtitle: Option<String>, children: Element) -> Element {
    rsx! {
        header { class: "sticky top-0 z-10 bg-base-100/90 backdrop-blur border-b border-base-300",
            div { class: "max-w-xl mx-auto px-8 py-4 flex items-center gap-3",
                Avatar { name: title.clone(), large: true }
                div { class: "flex-1 min-w-0",
                    h2 { class: "font-serif text-xl truncate", "{title}" }
                    if let Some(s) = subtitle {
                        p { class: "text-sm text-base-content/60 truncate", "{s}" }
                    }
                }
                div { class: "flex items-center gap-2", {children} }
            }
        }
    }
}

/// A "…" button (or `icon`) with a menu of things not needed every day.
/// Opens upward with `up` (for the sidebar footer). Choosing an item, a
/// click outside or Escape closes it; the first item takes the focus when
/// it opens.
#[component]
pub fn Menu(
    id: String,
    title: String,
    #[props(default)] up: bool,
    #[props(default = MORE)] icon: &'static str,
    children: Element,
) -> Element {
    let mut open = use_signal(|| false);
    let place = if up {
        "bottom-full mb-1 left-0"
    } else {
        "top-full mt-1 right-0"
    };
    let menu_id = format!("{id}-items");
    let focus_id = menu_id.clone();
    rsx! {
        div { class: "relative",
            button {
                id: "{id}",
                class: "btn btn-ghost btn-sm btn-square",
                title: "{title}",
                "aria-label": "{title}",
                "aria-haspopup": "menu",
                "aria-expanded": "{open()}",
                onclick: move |_| open.toggle(),
                Icon { d: icon }
            }
            if open() {
                div { class: "fixed inset-0 z-20", onclick: move |_| open.set(false) }
                div {
                    id: "{menu_id}",
                    role: "menu",
                    class: "absolute {place} z-30 w-60 rounded-box border border-base-300 bg-base-100 shadow-lg p-1 flex flex-col",
                    onmounted: move |_| {
                        document::eval(&format!(
                            "const m = document.getElementById({focus_id:?}); const b = m && m.querySelector('button'); if (b) b.focus();"
                        ));
                    },
                    onkeydown: move |e| {
                        if e.key() == Key::Escape {
                            e.stop_propagation();
                            open.set(false);
                        }
                    },
                    // Items are buttons; any click on one closes the menu.
                    onclick: move |_| open.set(false),
                    {children}
                }
            }
        }
    }
}

/// Class for a [`Menu`] item.
pub const MENU_ITEM: &str = "nav-link w-full text-left text-sm";

#[component]
pub fn Help(label: &'static str, children: Element) -> Element {
    rsx! {
        details { class: "text-sm",
            summary { class: "cursor-pointer font-medium text-base-content/70 hover:text-base-content", "{label}" }
            div { class: "mt-1 text-base-content/70", {children} }
        }
    }
}

/// A modal dialog over the window. Scrolls when the window is too low for
/// it; `m-auto` centres it without cutting off its top like grid centring
/// would. Escape calls `on_close`.
///
/// While open, everything outside it is `inert` (no focus, no clicks, hidden
/// from assistive tech), focus moves into it (unless a child already took
/// it) and comes back to where it was when it closes.
#[component]
pub fn Modal(label: String, #[props(default)] wide: bool, on_close: EventHandler<()>, children: Element) -> Element {
    let width = if wide { "max-w-lg" } else { "max-w-md" };
    let id = use_hook(|| {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!("modal-{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    });
    let open_id = id.clone();
    use_drop(move || {
        document::eval(&format!(
            "window.__riegelModalClose && window.__riegelModalClose({open_id:?});"
        ));
    });
    let mounted_id = id.clone();
    rsx! {
        div {
            id: "{id}",
            class: "fixed inset-0 z-40 flex overflow-y-auto bg-black/50 p-4 outline-none",
            role: "dialog",
            "aria-modal": "true",
            "aria-label": "{label}",
            tabindex: "-1",
            onmounted: move |_| {
                document::eval(&format!("{MODAL_JS}\nwindow.__riegelModalOpen({mounted_id:?});"));
            },
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    // Only the innermost dialog closes.
                    e.stop_propagation();
                    on_close.call(());
                }
            },
            div { class: "card card-elevated bg-base-100 w-full {width} m-auto",
                div { class: "card-body gap-4", {children} }
            }
        }
    }
}

/// Opens: makes every sibling of the dialog and of its ancestors inert
/// (remembering which it changed), then focuses the dialog unless focus is
/// already inside. Closes: undoes exactly that and restores the focus.
const MODAL_JS: &str = r#"
window.__riegelModals = window.__riegelModals || {};
window.__riegelModalOpen = window.__riegelModalOpen || function (id) {
  const d = document.getElementById(id);
  if (!d || window.__riegelModals[id]) return;
  const state = { prev: document.activeElement, inerted: [] };
  for (let n = d; n && n.parentElement && n !== document.body; n = n.parentElement) {
    for (const s of n.parentElement.children) {
      if (s !== n && !s.inert) { s.inert = true; state.inerted.push(s); }
    }
  }
  window.__riegelModals[id] = state;
  setTimeout(() => { if (!d.contains(document.activeElement)) d.focus(); }, 0);
};
window.__riegelModalClose = window.__riegelModalClose || function (id) {
  const state = window.__riegelModals[id];
  if (!state) return;
  delete window.__riegelModals[id];
  for (const s of state.inerted) s.inert = false;
  if (state.prev && state.prev.isConnected) state.prev.focus();
};
"#;

/// Short-lived message in the bottom-right corner. Provided as context by `VaultView`.
#[derive(Clone, Copy)]
pub struct Toast {
    msg: Signal<Option<(String, bool)>>,
    seq: Signal<u64>,
}

impl Toast {
    pub fn ok(self, msg: impl Into<String>) {
        self.show(msg.into(), false);
    }

    pub fn err(self, msg: impl Into<String>) {
        self.show(msg.into(), true);
    }

    fn show(mut self, msg: String, error: bool) {
        self.msg.set(Some((msg, error)));
        *self.seq.write() += 1;
    }
}

/// Provides a `Toast` to children and renders it.
pub fn use_toast() -> Toast {
    let toast = use_context_provider(|| Toast {
        msg: Signal::new(None),
        seq: Signal::new(0),
    });
    // Runs in the provider's scope, so the timer survives the caller unmounting
    // (e.g. the editor closing after "Saved").
    use_effect(move || {
        let seq = (toast.seq)();
        let mut msg = toast.msg;
        spawn(async move {
            tokio::time::sleep(Duration::from_millis(2500)).await;
            if *toast.seq.peek() == seq {
                msg.set(None);
            }
        });
    });
    toast
}

#[component]
pub fn ToastView() -> Element {
    let toast: Toast = use_context();
    let Some((msg, error)) = (toast.msg)() else {
        return rsx! {};
    };
    rsx! {
        div { class: "toast toast-end",
            div {
                role: "status",
                class: if error { "alert alert-error alert-soft animate-toast-in text-sm" } else { "alert animate-toast-in text-sm" },
                "{msg}"
            }
        }
    }
}
