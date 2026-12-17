//! "Set up sync" for the open vault: the S3 settings form. All checks and
//! the setup itself are `riegel_platform::sync::init` (probe, validation,
//! sync lock, first sync), run off the UI thread.

use dioxus::prelude::*;
use jiff::Timestamp;
use riegel_core::{SyncConfig, Vault};
use riegel_platform::sync::{self, FirstSyncFailed, Problem};

use crate::sync::{SyncState, SyncStatus};
use crate::ui::Modal;
use crate::vault_view::{Dialog, Dialogs};
use crate::{Current, Session, store};

#[derive(Clone, PartialEq)]
enum Step {
    Form,
    Checking,
    /// The probe or the setup failed; nothing was saved.
    Failed {
        problem: Problem,
        detail: String,
    },
    /// Sync is on; `first_sync` is the first sync's failure, if any.
    Done {
        first_sync: Option<Problem>,
    },
}

/// Per-field messages from the last submit.
#[derive(Clone, Default, PartialEq)]
struct Invalid {
    endpoint: Option<String>,
    bucket: Option<String>,
    prefix: Option<String>,
    access_key_id: Option<String>,
    secret: Option<String>,
}

impl Invalid {
    fn any(&self) -> bool {
        *self != Self::default()
    }
}

#[component]
pub fn SetupSync() -> Element {
    let session: Session = use_context();
    let current: Current = use_context();
    let mut dialogs: Dialogs = use_context();
    let mut status: SyncStatus = use_context();
    let mut endpoint = use_signal(String::new);
    let mut region = use_signal(|| "us-east-1".to_string());
    let mut bucket = use_signal(String::new);
    let mut prefix = use_signal(String::new);
    let mut access_key_id = use_signal(String::new);
    let mut secret = use_signal(String::new);
    let mut device_name = use_signal(sync::default_device_name);
    let mut invalid = use_signal(Invalid::default);
    let mut step = use_signal(|| Step::Form);
    let name = current.read().name.clone();

    let busy = move || step() == Step::Checking;
    let mut close = move || {
        if !busy() {
            secret.set(String::new());
            dialogs.set(None);
        }
    };

    let config = move || SyncConfig {
        endpoint: endpoint().trim().to_string(),
        region: Some(region().trim().to_string())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "us-east-1".into()),
        bucket: bucket().trim().to_string(),
        prefix: prefix().trim().to_string(),
        access_key_id: access_key_id().trim().to_string(),
        secret_access_key: secret(),
    };

    // The same checks as `SyncConfig::validate` (which `init` runs again),
    // per field: each part is validated with valid stand-ins for the others.
    let validate = move |c: &SyncConfig| {
        let field = |c: SyncConfig| match c.validate() {
            Ok(()) => None,
            Err(riegel_core::Error::SyncConfig(m)) => Some(sentence(m)),
            Err(e) => Some(e.to_string()),
        };
        let mut only_endpoint = c.clone();
        only_endpoint.prefix.clear();
        let mut only_prefix = c.clone();
        only_prefix.endpoint = "https://s3.amazonaws.com".into();
        let required = |v: &str, msg: &str| v.is_empty().then(|| msg.to_string());
        Invalid {
            endpoint: required(&c.endpoint, "Enter the S3 endpoint URL.").or_else(|| field(only_endpoint)),
            bucket: required(&c.bucket, "Enter the bucket name."),
            prefix: field(only_prefix),
            access_key_id: required(&c.access_key_id, "Enter the access key ID."),
            secret: required(&c.secret_access_key, "Enter the secret access key."),
        }
    };

    let mut submit = move || {
        if busy() {
            return;
        }
        let config = config();
        let problems = validate(&config);
        let bad = problems.any();
        invalid.set(problems);
        if bad {
            return;
        }
        let Some(key) = session.peek().as_ref().map(|v| v.key().clone()) else {
            return;
        };
        let store = store(current);
        let path = current.peek().path.clone();
        let this_device = Some(device_name().trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(sync::default_device_name);
        step.set(Step::Checking);
        let expected = key.clone();
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let mut vault = Vault::unlock_with_key(&store.load()?, key.clone())?;
                let outcome = sync::init(&store, &mut vault, config, &this_device);
                // Whatever happened, the session shows the file as it is now.
                let fresh = Vault::unlock_with_key(&store.load()?, key)?;
                Ok((outcome, fresh))
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r);
            // Locked or switched meanwhile: this dialog is gone with the vault view.
            if current.peek().path != path {
                return;
            }
            match result {
                Ok((outcome, fresh)) => {
                    if !crate::refresh(session, &expected, fresh) {
                        return;
                    }
                    match outcome {
                        Ok(_) => {
                            secret.set(String::new());
                            status.state.set(SyncState::Synced { at: Timestamp::now() });
                            step.set(Step::Done { first_sync: None });
                        }
                        Err(e) if e.is::<FirstSyncFailed>() => {
                            secret.set(String::new());
                            status.state.set(SyncState::failed(&e, None));
                            step.set(Step::Done {
                                first_sync: Some(Problem::of(&e)),
                            });
                        }
                        Err(e) => step.set(Step::Failed {
                            problem: Problem::of(&e),
                            detail: format!("{e:#}"),
                        }),
                    }
                }
                Err(e) => step.set(Step::Failed {
                    problem: Problem::of(&e),
                    detail: format!("{e:#}"),
                }),
            }
        });
    };

    if let Step::Done { first_sync } = step() {
        let config = session.read().as_ref().and_then(|v| v.sync_config().cloned());
        let (bucket, host) = config
            .as_ref()
            .map(|c| (c.bucket.clone(), crate::ui::host(&c.endpoint)))
            .unwrap_or_default();
        return rsx! {
            Modal { label: "Sync is on", on_close: move |_| close(),
                h2 { class: "font-serif text-xl", "Sync is on" }
                p { class: "text-sm text-base-content/70",
                    "“{name}” now syncs, end-to-end encrypted, through the bucket “{bucket}” on {host}."
                }
                if let Some(problem) = first_sync {
                    div { role: "alert", class: "alert alert-warning alert-soft text-sm",
                        "First sync failed. {problem.summary()} Click the sidebar status to retry."
                    }
                }
                div { class: "flex justify-end gap-2",
                    button { class: "btn", onclick: move |_| close(), "Done" }
                    if first_sync.is_none() {
                        button {
                            class: "btn btn-primary",
                            onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                            onclick: move |_| dialogs.set(Some(Dialog::ConnectDevice)),
                            "Connect a device"
                        }
                    }
                }
            }
        };
    }

    let checking = busy();
    let on_enter = move |e: KeyboardEvent| {
        if e.key() == Key::Enter {
            submit();
        }
    };
    let bad = invalid();
    rsx! {
        Modal { label: "Set up sync", wide: true, on_close: move |_| close(),
            div {
                h2 { class: "font-serif text-xl", "Set up sync for “{name}”" }
                p { class: "text-sm text-base-content/70 mt-1",
                    "Use an S3 bucket with conditional writes. Riegel encrypts entries before upload."
                }
            }
            fieldset { class: "fieldset gap-2 py-0", disabled: checking,
                Field { id: "sync-endpoint", label: "Endpoint", error: bad.endpoint.clone(),
                    input { id: "sync-endpoint", class: if bad.endpoint.is_some() { "input input-error w-full" } else { "input w-full" },
                        placeholder: "https://s3.eu-central-1.amazonaws.com",
                        value: endpoint(),
                        onmounted: move |e| async move { let _ = e.set_focus(true).await; },
                        oninput: move |e| { endpoint.set(e.value()); invalid.write().endpoint = None; },
                        onkeydown: on_enter,
                    }
                }
                div { class: "grid grid-cols-2 gap-3",
                    Field { id: "sync-bucket", label: "Bucket", error: bad.bucket.clone(),
                        input { id: "sync-bucket", class: if bad.bucket.is_some() { "input input-error w-full" } else { "input w-full" },
                            value: bucket(),
                            oninput: move |e| { bucket.set(e.value()); invalid.write().bucket = None; },
                            onkeydown: on_enter,
                        }
                    }
                    Field { id: "sync-region", label: "Region", error: None,
                        input { id: "sync-region", class: "input w-full", value: region(),
                            oninput: move |e| region.set(e.value()), onkeydown: on_enter,
                        }
                    }
                }
                div { class: "grid grid-cols-2 gap-3",
                    Field { id: "sync-key-id", label: "Access key ID", error: bad.access_key_id.clone(),
                        input { id: "sync-key-id", class: if bad.access_key_id.is_some() { "input input-error w-full" } else { "input w-full" },
                            value: access_key_id(),
                            oninput: move |e| { access_key_id.set(e.value()); invalid.write().access_key_id = None; },
                            onkeydown: on_enter,
                        }
                    }
                    Field { id: "sync-secret", label: "Secret access key", error: bad.secret.clone(),
                        input { id: "sync-secret", class: if bad.secret.is_some() { "input input-error w-full" } else { "input w-full" },
                            r#type: "password",
                            value: secret(),
                            oninput: move |e| { secret.set(e.value()); invalid.write().secret = None; },
                            onkeydown: on_enter,
                        }
                    }
                }
                div { class: "grid grid-cols-2 gap-3",
                    Field { id: "sync-prefix", label: "Prefix (optional)", error: bad.prefix.clone(),
                        input { id: "sync-prefix", class: if bad.prefix.is_some() { "input input-error w-full" } else { "input w-full" },
                            placeholder: "riegel/",
                            value: prefix(),
                            oninput: move |e| { prefix.set(e.value()); invalid.write().prefix = None; },
                            onkeydown: on_enter,
                        }
                    }
                    Field { id: "sync-device-name", label: "Device name", error: None,
                        input { id: "sync-device-name", class: "input w-full", value: device_name(),
                            oninput: move |e| device_name.set(e.value()), onkeydown: on_enter,
                        }
                    }
                }
            }
            if let Step::Failed { problem, detail } = step() {
                Failure { problem, detail }
            }
            div { class: "flex justify-end gap-2",
                button { class: "btn", disabled: checking, onclick: move |_| close(), "Cancel" }
                button { class: "btn btn-primary", disabled: checking, onclick: move |_| submit(),
                    if checking {
                        span { class: "loading loading-spinner loading-sm" }
                        "Checking the bucket…"
                    } else {
                        "Turn on sync"
                    }
                }
            }
        }
    }
}

#[component]
fn Field(id: &'static str, label: &'static str, error: Option<String>, children: Element) -> Element {
    rsx! {
        div { class: "flex flex-col gap-1",
            label { class: "fieldset-label", r#for: id, "{label}" }
            {children}
            if let Some(e) = error {
                p { class: "text-xs text-error", "{e}" }
            }
        }
    }
}

/// Why the setup failed, in plain words; the error chain on request.
#[component]
fn Failure(problem: Problem, detail: String) -> Element {
    let advice = match problem {
        Problem::NoConditionalWrites => {
            " Use one that honours If-Match and If-None-Match (AWS S3, Cloudflare R2, RustFS)."
        }
        Problem::Unreachable => " Check the endpoint URL and your connection.",
        _ => "",
    };
    rsx! {
        div { role: "alert", class: "alert alert-error alert-soft text-sm",
            div { class: "flex flex-col items-start gap-1 min-w-0",
                p { "{problem.summary()}{advice} Nothing was saved." }
                crate::ui::Help { label: "Technical details",
                    p { class: "font-mono text-xs break-all whitespace-pre-wrap", "{detail}" }
                }
            }
        }
    }
}

/// `the endpoint must …` → `The endpoint must ….`
fn sentence(message: &str) -> String {
    let mut chars = message.chars();
    let first = chars.next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
    format!("{first}{}.", chars.as_str())
}
