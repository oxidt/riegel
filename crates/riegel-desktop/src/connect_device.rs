//! "Connect a device": a pairing offer as QR code and text (no vault key, no
//! S3 secret), then the new device's request and the six digits it shows,
//! typed here. The steps are `riegel_platform::pairing`, run off the UI
//! thread; closing the dialog always ends the offer and removes its bucket
//! objects.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use dioxus::prelude::*;
use riegel_core::Vault;
use riegel_platform::pairing::{self, PairingError, PairingOffer, Pickup};
use riegel_platform::qr;
use zeroize::Zeroizing;

use crate::ui::Modal;
use crate::{Current, Session, clipboard, store};

/// Runs `f` on a blocking thread.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
}

#[derive(Clone, PartialEq)]
enum Stage {
    Creating,
    /// The code is up; waiting for a request.
    Showing,
    Request {
        name: String,
    },
    Approving {
        name: String,
    },
    /// Approved; waiting until the new device has saved the vault.
    Waiting {
        name: String,
    },
    Connected {
        name: String,
    },
    /// Approved; whether it joined can't be told (the bucket answers 403).
    Unconfirmed {
        name: String,
    },
    NotPickedUp {
        name: String,
    },
    Rejected,
    Failed(String),
}

type Shared = Arc<Mutex<PairingOffer>>;

fn now_secs() -> u64 {
    riegel_core::now_ms() / 1000
}

#[component]
pub fn ConnectDialog(on_close: EventHandler<()>) -> Element {
    let current: Current = use_context();
    let session: Session = use_context();
    let mut stage = use_signal(|| Stage::Creating);
    let mut offer = use_signal(|| None::<Shared>);
    // The code in both forms: wiped on drop.
    let mut text = use_signal(|| None::<Zeroizing<String>>);
    let mut svg = use_signal(|| None::<Zeroizing<String>>);
    let mut expires = use_signal(|| 0u64);
    let mut now = use_signal(now_secs);
    let mut typed = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    // Never read from the offer on the UI thread: its lock is held across
    // network calls.
    let mut attempts = use_signal(|| pairing::CODE_ATTEMPTS_LEFT);
    let name = current.read().name.clone();

    // Create the offer, then wait for a request.
    use_hook(move || {
        let key = session.peek().as_ref().map(|v| v.key().clone());
        let store = store(current);
        spawn(async move {
            let Some(key) = key else { return };
            match blocking(move || pairing::create_offer(&store, &key)).await {
                Ok(created) => {
                    let code = Zeroizing::new(created.text().to_string());
                    match qr::Matrix::new(&code) {
                        Ok(m) => svg.set(Some(m.to_svg(4))),
                        Err(e) => error.set(Some(format!("{e:#}"))),
                    }
                    expires.set(created.expires_at());
                    text.set(Some(code));
                    let shared: Shared = Arc::new(Mutex::new(created));
                    offer.set(Some(shared.clone()));
                    stage.set(Stage::Showing);
                    loop {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        if *stage.peek() != Stage::Showing {
                            return;
                        }
                        let o = shared.clone();
                        match blocking(move || pairing::fetch_request(&mut o.lock().expect("offer"))).await {
                            Ok(Some(request)) => {
                                stage.set(Stage::Request { name: request.name });
                                return;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                stage.set(Stage::Failed(failure(&e)));
                                return;
                            }
                        }
                    }
                }
                Err(e) => stage.set(Stage::Failed(format!("{e:#}"))),
            }
        });
        // The countdown.
        spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                now.set(now_secs());
            }
        });
    });

    // Closing always ends the offer and removes its objects; after a
    // refusal a moment later, so the other device can read it.
    use_drop(move || {
        if let Some(o) = offer.peek().clone() {
            let rejected = *stage.peek() == Stage::Rejected;
            std::thread::spawn(move || {
                if rejected {
                    std::thread::sleep(Duration::from_secs(5));
                }
                o.lock().expect("offer").cancel();
            });
        }
    });

    let mut approve = move || {
        let digits: String = typed().chars().filter(char::is_ascii_digit).collect();
        let (Some(o), Stage::Request { name }) = (offer(), stage()) else {
            return;
        };
        if digits.len() != 6 {
            error.set(Some("Type all six digits shown on the other device.".into()));
            return;
        }
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        error.set(None);
        stage.set(Stage::Approving { name: name.clone() });
        spawn(async move {
            let (o2, key2, store2) = (
                o.clone(),
                key.clone(),
                riegel_platform::store::VaultStore::at(store.path().to_owned()),
            );
            let approved =
                blocking(move || pairing::approve(&store2, &key2, &mut o2.lock().expect("offer"), &digits)).await;
            match approved {
                Ok(_) => {
                    // The vault changed (a device more): show it as it is now.
                    let (key3, store3) = (key.clone(), store);
                    if let Ok(v) = blocking(move || Ok(Vault::unlock_with_key(&store3.load()?, key3)?)).await {
                        crate::refresh(session, &key, v);
                    }
                    stage.set(Stage::Waiting { name: name.clone() });
                    // One short look at a time, the lock held only for it:
                    // closing the dialog can clean up at once.
                    loop {
                        let o2 = o.clone();
                        let step = blocking(move || pairing::check_pickup(&mut o2.lock().expect("offer"))).await;
                        let next = match step {
                            Ok(Pickup::Pending) => {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                continue;
                            }
                            Ok(Pickup::Joined) => Stage::Connected { name },
                            Ok(Pickup::Unconfirmed) => Stage::Unconfirmed { name },
                            Ok(Pickup::NotPickedUp) => Stage::NotPickedUp { name },
                            Err(e) => Stage::Failed(format!("{e:#}")),
                        };
                        stage.set(next);
                        break;
                    }
                }
                Err(e) => match e.downcast_ref::<PairingError>() {
                    Some(PairingError::WrongCode { left }) if *left > 0 => {
                        attempts.set(*left);
                        typed.set(String::new());
                        error.set(Some(format!(
                            "That code doesn't match. {left} attempt{} left.",
                            if *left == 1 { "" } else { "s" }
                        )));
                        stage.set(Stage::Request { name });
                    }
                    _ => stage.set(Stage::Failed(failure(&e))),
                },
            }
        });
    };
    let reject = move |_| {
        let Some(o) = offer() else { return };
        stage.set(Stage::Rejected);
        spawn(async move {
            let _ = blocking(move || o.lock().expect("offer").refuse()).await;
        });
    };

    let left = expires().saturating_sub(now());
    let countdown = format!("{}:{:02}", left / 60, left % 60);
    rsx! {
        Modal { label: "Connect a device", on_close: move |_| on_close.call(()),
            h2 { class: "font-serif text-xl", "Connect a device to “{name}”" }
            match stage() {
                Stage::Creating => rsx! {
                    p { class: "text-sm flex items-center gap-2",
                        span { class: "loading loading-spinner loading-sm" }
                        "Syncing and making a pairing code…"
                    }
                },
                Stage::Showing => rsx! {
                    p { class: "text-sm text-base-content/70",
                        "On the iPhone: Connect to Your Vault → Scan QR Code. On another computer: "
                        code { class: "font-mono text-xs", "riegel sync join" }
                        " and paste the text."
                    }
                    if let Some(markup) = svg.read().as_ref() {
                        div {
                            class: "mx-auto rounded-lg bg-white p-2",
                            style: "width: clamp(200px, calc(100vh - 300px), 340px); aspect-ratio: 1;",
                            dangerous_inner_html: "{**markup}",
                        }
                    }
                    div { class: "flex items-center justify-between gap-2 text-sm",
                        span { id: "connect-countdown", class: "tabular-nums text-base-content/70", "Valid for {countdown} · waiting for the device…" }
                        button { class: "btn btn-sm",
                            onclick: move |_| {
                                if let Some(t) = text.peek().as_ref()
                                    && let Err(e) = clipboard::copy(t.to_string())
                                {
                                    error.set(Some(format!("{e:#}")));
                                }
                            },
                            "Copy as text"
                        }
                    }
                    p { class: "text-xs text-base-content/60",
                        "The code works once. To approve the new device, enter its six digits here."
                    }
                },
                Stage::Request { name: device } => rsx! {
                    p { class: "text-sm", "“{device}” wants to join." }
                    p { class: "text-sm text-base-content/70", "Only approve a device you’re holding. Enter the six digits it shows." }
                    input {
                        id: "connect-code",
                        class: "input input-lg w-full text-center font-mono tracking-widest",
                        inputmode: "numeric",
                        autocomplete: "off",
                        placeholder: "123 456",
                        value: typed(),
                        onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                        oninput: move |e| {
                            let digits: String = e.value().chars().filter(char::is_ascii_digit).take(6).collect();
                            let shown = if digits.len() > 3 { format!("{} {}", &digits[..3], &digits[3..]) } else { digits };
                            typed.set(shown);
                        },
                        onkeydown: move |e| if e.key() == Key::Enter { approve() },
                    }
                    p { class: "text-xs text-base-content/60", "{attempts} attempts left · valid for {countdown}" }
                    if let Some(e) = error() {
                        div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
                    }
                    div { class: "flex justify-end gap-2",
                        button { class: "btn", onclick: reject, "Reject" }
                        button { class: "btn btn-primary", onclick: move |_| approve(), "Approve" }
                    }
                },
                Stage::Approving { name: device } => rsx! {
                    p { class: "text-sm flex items-center gap-2",
                        span { class: "loading loading-spinner loading-sm" }
                        "Adding “{device}”…"
                    }
                },
                Stage::Waiting { name: device } => rsx! {
                    p { class: "text-sm flex items-center gap-2",
                        span { class: "loading loading-spinner loading-sm" }
                        "Approved. Waiting for “{device}” to finish…"
                    }
                },
                Stage::Connected { name: device } => rsx! {
                    div { role: "status", class: "alert alert-success alert-soft text-sm", "“{device}” is connected." }
                },
                Stage::Unconfirmed { name: device } => rsx! {
                    div { role: "status", class: "alert alert-info alert-soft text-sm",
                        "“{device}” was approved. Check Sync settings to confirm it joined and can sync."
                    }
                },
                Stage::NotPickedUp { name: device } => rsx! {
                    div { role: "alert", class: "alert alert-warning alert-soft text-sm",
                        "The code expired before “{device}” finished connecting. If it never syncs, remove it in Sync settings."
                    }
                },
                Stage::Rejected => rsx! {
                    p { class: "text-sm", "Rejected. The other device is told, and the code no longer works." }
                },
                Stage::Failed(message) => rsx! {
                    div { role: "alert", class: "alert alert-error alert-soft text-sm", "{message}" }
                },
            }
            if !matches!(stage(), Stage::Request { .. }) && let Some(e) = error() {
                div { role: "alert", class: "alert alert-error alert-soft text-sm", "{e}" }
            }
            if !matches!(stage(), Stage::Request { .. }) {
                div { class: "flex justify-end",
                    button { class: "btn",
                        onclick: move |_| on_close.call(()),
                        if matches!(stage(), Stage::Connected { .. } | Stage::Unconfirmed { .. } | Stage::NotPickedUp { .. } | Stage::Rejected | Stage::Failed(_)) { "Done" } else { "Cancel" }
                    }
                }
            }
        }
    }
}

/// One sentence for a pairing failure.
fn failure(e: &anyhow::Error) -> String {
    match e.downcast_ref::<PairingError>() {
        Some(PairingError::Expired) => "The code expired. Close this and start again.".into(),
        Some(PairingError::WrongCode { .. } | PairingError::Void) => {
            "Three incorrect codes. Close this window and start again.".into()
        }
        _ => format!("{e:#}"),
    }
}
