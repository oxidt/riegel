//! A small round icon per vault: by default the name's first letter on a
//! colour picked from the name; or a symbol and colour chosen in Vault
//! details, kept per device in the registry (see [`vaults::Icon`]).

use std::path::Path;

use dioxus::prelude::*;
use riegel_platform::vaults::{self, Icon, VaultRef};

use crate::links::same;
use crate::ui::Modal;

/// Colour ids and their fill: Tailwind's 700 shades, each at least 4.5:1
/// against the white letter or symbol, and set off from the dark theme.
pub const COLORS: [(&str, &str); 8] = [
    ("red", "#b91c1c"),
    ("orange", "#c2410c"),
    ("amber", "#b45309"),
    ("green", "#15803d"),
    ("teal", "#0f766e"),
    ("blue", "#1d4ed8"),
    ("violet", "#6d28d9"),
    ("pink", "#be185d"),
];

// Lucide icon paths (ISC), like the set in `ui.rs`.
pub const SYMBOLS: [(&str, &str); 12] = [
    (
        "person",
        r#"<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>"#,
    ),
    (
        "briefcase",
        r#"<path d="M16 20V4a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16"/><rect width="20" height="14" x="2" y="6" rx="2"/>"#,
    ),
    (
        "house",
        r#"<path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8"/><path d="M3 10a2 2 0 0 1 .709-1.528l7-5.999a2 2 0 0 1 2.582 0l7 5.999A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>"#,
    ),
    (
        "heart",
        r#"<path d="M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z"/>"#,
    ),
    (
        "star",
        r#"<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>"#,
    ),
    (
        "key",
        r#"<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>"#,
    ),
    (
        "shield",
        r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>"#,
    ),
    (
        "globe",
        r#"<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>"#,
    ),
    (
        "code",
        r#"<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>"#,
    ),
    (
        "card",
        r#"<rect width="20" height="14" x="2" y="5" rx="2"/><line x1="2" x2="22" y1="10" y2="10"/>"#,
    ),
    (
        "people",
        r#"<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>"#,
    ),
    (
        "folder",
        r#"<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>"#,
    ),
];

/// The default colour for `name`: FNV-1a of its bytes, so a name always
/// gets the same one, on every build and device.
pub fn default_color(name: &str) -> &'static str {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    COLORS[(hash % COLORS.len() as u64) as usize].1
}

/// The name's first letter or digit, uppercase; `?` without one.
pub fn letter(name: &str) -> String {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .and_then(|c| c.to_uppercase().next())
        .map_or_else(|| "?".into(), String::from)
}

/// The fill and the symbol (`None`: the letter) to draw; unknown ids fall
/// back to the default.
pub fn look(name: &str, icon: &Icon) -> (&'static str, Option<&'static str>) {
    let pick = |table: &[(&str, &'static str)], id: &Option<String>| {
        id.as_deref()
            .and_then(|id| table.iter().find(|(k, _)| *k == id))
            .map(|(_, v)| *v)
    };
    (
        pick(&COLORS, &icon.color).unwrap_or_else(|| default_color(name)),
        pick(&SYMBOLS, &icon.symbol),
    )
}

/// The icons of the registered vaults, read once. Provided as context at the
/// root; Vault details reloads it after a change.
pub type Icons = Signal<Vec<(VaultRef, Icon)>>;

pub fn load() -> Vec<(VaultRef, Icon)> {
    vaults::icons().unwrap_or_default()
}

/// The icon of the vault at `path` (by its file, any registered name); the
/// default for one that isn't registered.
pub fn icon_of(icons: &[(VaultRef, Icon)], path: &Path) -> Icon {
    icons
        .iter()
        .find(|(v, _)| same(&v.path, path))
        .map(|(_, i)| i.clone())
        .unwrap_or_default()
}

/// A vault's round icon. With `label`, it stands for the vault's name (an
/// image with that accessible name and hover title); else it is decoration
/// next to the name.
#[component]
pub fn VaultIcon(name: String, icon: Icon, #[props(default)] large: bool, #[props(default)] label: bool) -> Element {
    let (fill, symbol) = look(&name, &icon);
    let size = if large { "size-7 text-sm" } else { "size-5 text-[11px]" };
    let svg = if large { "size-4" } else { "size-3" };
    rsx! {
        span {
            class: "inline-grid place-items-center shrink-0 rounded-full font-semibold text-white {size}",
            style: "background-color: {fill}",
            role: if label { "img" } else { "presentation" },
            "aria-label": if label { name.clone() } else { String::new() },
            "aria-hidden": if label { "false" } else { "true" },
            title: if label { name.clone() } else { String::new() },
            if let Some(d) = symbol {
                svg {
                    class: "{svg}",
                    "viewBox": "0 0 24 24",
                    fill: "none",
                    stroke: "currentColor",
                    "stroke-width": "2.25",
                    "stroke-linecap": "round",
                    "stroke-linejoin": "round",
                    dangerous_inner_html: d,
                }
            } else {
                "{letter(&name)}"
            }
        }
    }
}

/// All Vaults: up to three icons of the open vaults, overlapping.
#[component]
pub fn StackedIcons(vaults: Vec<(String, Icon)>) -> Element {
    rsx! {
        span { class: "inline-flex shrink-0 -space-x-2", "aria-hidden": "true",
            for (name, icon) in vaults.into_iter().take(3) {
                span { class: "rounded-full ring-2 ring-base-200 inline-flex",
                    VaultIcon { name, icon }
                }
            }
        }
    }
}

/// Vault details: the shown vault's name, its icon to choose, and its file
/// (the only place the app shows the path), to copy or show in Finder.
#[component]
pub fn DetailsDialog(on_close: EventHandler<()>) -> Element {
    let current: crate::Current = use_context();
    let mut icons: Icons = use_context();
    let toast: crate::ui::Toast = use_context();
    let mut error = use_signal(|| None::<String>);
    let vault = current.read().clone();
    let registered = icons.read().iter().find(|(v, _)| same(&v.path, &vault.path)).cloned();
    let icon = registered.as_ref().map(|(_, i)| i.clone()).unwrap_or_default();
    let path = vault.path.display().to_string();

    // A symbol and/or colour id to set (`None`: keep), or both `None` with
    // `reset`: back to the default.
    let set = use_callback(
        move |(symbol, color, reset): (Option<&'static str>, Option<&'static str>, bool)| {
            let path = current.peek().path.clone();
            let Some((v, mut next)) = icons.peek().iter().find(|(v, _)| same(&v.path, &path)).cloned() else {
                return;
            };
            if reset {
                next = Icon::default();
            }
            if let Some(s) = symbol {
                next.symbol = Some(s.into());
            }
            if let Some(c) = color {
                next.color = Some(c.into());
            }
            match vaults::set_icon(&v.name, next) {
                Ok(()) => {
                    icons.set(load());
                    error.set(None);
                }
                Err(e) => error.set(Some(format!("{e:#}"))),
            }
        },
    );
    let copy_path = {
        let path = path.clone();
        move |_| match riegel_platform::clipboard::set_text(&path) {
            Ok(()) => toast.ok("Path copied"),
            Err(e) => toast.err(format!("Copy failed: {e:#}")),
        }
    };
    let (fill, symbol) = look(&vault.name, &icon);
    rsx! {
        Modal { label: "Vault details", on_close: move |_| on_close.call(()),
            div { class: "flex items-center gap-3",
                VaultIcon { name: vault.name.clone(), icon: icon.clone(), large: true }
                h2 { class: "font-serif text-xl truncate", "{vault.name}" }
            }
            if registered.is_some() {
                div { class: "flex flex-col gap-2",
                    p { class: "text-sm text-base-content/70", "Icon" }
                    div { class: "flex flex-wrap gap-1",
                        button {
                            class: if symbol.is_none() { "btn btn-sm btn-square btn-active" } else { "btn btn-sm btn-square" },
                            title: "Use the letter",
                            "aria-label": "Use the letter",
                            onclick: move |_| set((None, None, true)),
                            "{letter(&vault.name)}"
                        }
                        for (id, d) in SYMBOLS {
                            button {
                                key: "{id}",
                                class: if symbol == Some(d) { "btn btn-sm btn-square btn-active" } else { "btn btn-sm btn-square" },
                                title: "{id}",
                                "aria-label": "Symbol {id}",
                                onclick: move |_| set((Some(id), None, false)),
                                crate::ui::Icon { d }
                            }
                        }
                    }
                    div { class: "flex flex-wrap gap-2",
                        for (id, hex) in COLORS {
                            button {
                                key: "{id}",
                                class: if fill == hex { "size-6 rounded-full ring-2 ring-base-content" } else { "size-6 rounded-full" },
                                style: "background-color: {hex}",
                                title: "{id}",
                                "aria-label": "Colour {id}",
                                onclick: move |_| set((None, Some(id), false)),
                            }
                        }
                    }
                }
            } else {
                p { class: "text-sm text-base-content/70",
                    "Not in the vault list on this Mac, so it keeps its default icon."
                }
            }
            div { class: "flex flex-col gap-2",
                p { class: "text-sm text-base-content/70", "File" }
                code { id: "vault-path", class: "select-all break-all text-xs bg-base-200 rounded px-2 py-1", "{path}" }
                div { class: "flex gap-2",
                    button { class: "btn btn-sm", onclick: copy_path, "Copy path" }
                    if cfg!(target_os = "macos") {
                        button { class: "btn btn-sm",
                            onclick: move |_| {
                                if let Err(e) = std::process::Command::new("open").arg("-R").arg(&vault.path).spawn() {
                                    toast.err(format!("{e:#}"));
                                }
                            },
                            "Show in Finder"
                        }
                    }
                }
            }
            if let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            div { class: "flex justify-end",
                button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_stable_and_the_letter_has_a_fallback() {
        assert_eq!(default_color("Personal"), default_color("Personal"));
        // Spread over the palette, not one colour for all.
        let names = ["Personal", "Work", "Family", "Club", "Trip", "Home", "Business", "Kids"];
        let colors: std::collections::BTreeSet<_> = names.iter().map(|n| default_color(n)).collect();
        assert!(colors.len() >= 4, "{colors:?}");
        assert_eq!(letter("work"), "W");
        assert_eq!(letter("  ß-team"), "S");
        assert_eq!(letter("--"), "?");
    }

    #[test]
    fn unknown_ids_fall_back_to_the_default() {
        let odd = Icon {
            symbol: Some("rocket".into()),
            color: Some("ultraviolet".into()),
        };
        assert_eq!(look("Work", &odd), (default_color("Work"), None));
        let chosen = Icon {
            symbol: Some("key".into()),
            color: Some("teal".into()),
        };
        assert_eq!(look("Work", &chosen), ("#0f766e", Some(SYMBOLS[5].1)));
    }
}
