use dioxus::prelude::*;
use riegel_core::{AgentAccess, BrokerRequest, Preset};
use uuid::Uuid;

use crate::{
    Current, Session, store,
    ui::{Toast, host},
};

#[derive(Clone, Copy, PartialEq)]
enum Provider {
    Cloudflare,
    Github,
    Custom,
}

enum Change {
    Mode(AgentAccess),
    Issues(String),
    Preset(Preset),
    Custom,
    Remove(String),
    RemoveIssues,
}

#[component]
pub fn AgentSettings(id: Uuid) -> Element {
    let mut session: Session = use_context();
    let current: Current = use_context();
    let toast: Toast = use_context();
    let mut repo = use_signal(String::new);
    let mut provider = use_signal(|| {
        let guard = session.peek();
        let url = guard
            .as_ref()
            .and_then(|v| v.get(id).ok())
            .and_then(|e| e.url.as_deref());
        match url.map(host).as_deref() {
            Some("github.com" | "api.github.com") => Provider::Github,
            Some("cloudflare.com" | "api.cloudflare.com" | "dash.cloudflare.com") | None => Provider::Cloudflare,
            _ => Provider::Custom,
        }
    });
    let mut hostname = use_signal(String::new);
    let mut path = use_signal(String::new);
    let mut fields = use_signal(String::new);
    let guard = session.read();
    let Some(vault) = guard.as_ref() else { return rsx! {} };
    let mode = vault.agent_access(id);
    let issues = vault.github_repository(id);
    let policies: Vec<_> = vault.http_policies(id).cloned().collect();
    let first = policies.first();
    let details = first.and_then(|p| match p.preset() {
        Some(Preset::GithubRepo(repo)) => Some(repo),
        _ => None,
    });
    let bound_repo = issues.or(details.as_deref().filter(|_| policies.len() == 1));
    let bound_host = first.map(|p| p.host.clone()).unwrap_or_default();
    let selected = if bound_repo.is_some() {
        Provider::Github
    } else if bound_host == "api.cloudflare.com" && policies.iter().all(|p| p.preset().is_some()) {
        Provider::Cloudflare
    } else if first.is_some() {
        Provider::Custom
    } else {
        provider()
    };
    let repository = bound_repo
        .map(str::to_owned)
        .unwrap_or_else(|| repo().trim().to_owned());
    let expected_repo = issues.map(str::to_owned);
    let expected_policies = policies.clone();
    let fixed_host = bound_host.clone();
    let save = use_callback(move |change: Change| {
        let mut guard = session.write();
        let Some(vault) = guard.as_mut() else { return };
        let expected = vault.get(id).ok().cloned();
        let result = store(current).modify(vault, |v| {
            if v.get(id).ok() != expected.as_ref()
                || v.agent_access(id) != mode
                || v.github_repository(id) != expected_repo.as_deref()
                || !v.http_policies(id).eq(&expected_policies)
            {
                anyhow::bail!("This entry changed elsewhere. Reopen it before changing agent access.");
            }
            match change {
                Change::Mode(next) => v.set_agent_access(id, next)?,
                Change::Issues(repo) => v.bind_github_issues(id, &repo)?,
                Change::Preset(preset) => v.bind_preset(id, &preset)?,
                Change::Custom => {
                    let host = if fixed_host.is_empty() {
                        hostname()
                    } else {
                        fixed_host.clone()
                    };
                    v.bind_http_get(id, host.trim(), path().trim(), &fields())?;
                }
                Change::Remove(path) => v.remove_http_get(id, &path),
                Change::RemoveIssues => v.clear_github_issues(id),
            }
            Ok(())
        });
        drop(guard);
        match result {
            Ok(()) => {
                repo.set(String::new());
                hostname.set(String::new());
                path.set(String::new());
                fields.set(String::new());
            }
            Err(err) => toast.err(format!("{err:#}")),
        }
    });
    let vault_id = vault.vault_id();
    rsx! {
        div { class: "px-4 py-3 flex flex-col gap-2",
            p { class: "text-xs text-base-content/60", "Agent access on this device" }
            div { class: "join", role: "group", aria_label: "Agent access on this device",
                for (value, label) in [(AgentAccess::Off, "Off"), (AgentAccess::ProxyOnly, "Proxy only"), (AgentAccess::Environment, "Environment")] {
                    button {
                        key: "{label}",
                        class: if mode == value { "join-item btn btn-sm btn-primary" } else { "join-item btn btn-sm" },
                        aria_pressed: "{mode == value}",
                        onclick: move |_| save.call(Change::Mode(value)),
                        "{label}"
                    }
                }
            }
            if mode == AgentAccess::ProxyOnly {
                p { class: "text-xs text-base-content/60",
                    "Approve one read or a timed session for repeated reads. Switching modes allows raw password reads again."
                }
                if first.is_none() && issues.is_none() {
                    div { class: "join", role: "group", aria_label: "API provider",
                        for (value, label) in [(Provider::Cloudflare,"Cloudflare"), (Provider::Github,"GitHub"), (Provider::Custom,"Custom GET")] {
                            button { key: "{label}",
                                class: if selected == value { "join-item btn btn-sm btn-primary" } else { "join-item btn btn-sm" },
                                aria_pressed: "{selected == value}",
                                onclick: move |_| provider.set(value), "{label}"
                            }
                        }
                    }
                }
                if selected == Provider::Cloudflare {
                    p { class: "text-sm font-medium", "Cloudflare · api.cloudflare.com" }
                    p { class: "text-xs text-base-content/60",
                        "Only connect a Cloudflare user token. Each read sends it to api.cloudflare.com. Listing zones requires Zone Read."
                    }
                    for (preset, label) in [(Preset::CloudflareVerify, "Allow token verification"), (Preset::CloudflareZones, "Allow listing zone names")] {
                        if !policies.iter().any(|p| p.path == preset.target().1) {
                            button { class: "btn btn-sm self-start", onclick: move |_| save.call(Change::Preset(preset.clone())),
                                "{label}"
                            }
                        }
                    }
                } else if selected == Provider::Github {
                    p { class: "text-sm font-medium", "GitHub · api.github.com" }
                    p { class: "text-xs text-base-content/60",
                        "Use a fine-grained GitHub token. Each read sends it to api.github.com. Issue titles require Issues read access."
                    }
                    if bound_repo.is_none() {
                        input { id: "github-repository", class: "input w-full", aria_label: "GitHub repository",
                            placeholder: "owner/repo", value: repo(), oninput: move |e| repo.set(e.value()) }
                    }
                    div { class: "flex flex-wrap gap-2",
                        if details.is_none() {
                            button { class: "btn btn-sm", disabled: repository.is_empty(),
                                onclick: {
                                    let name = repository.clone();
                                    move |_| save.call(Change::Preset(Preset::GithubRepo(name.clone())))
                                },
                                "Allow repository details"
                            }
                        }
                        if issues.is_none() {
                            button { class: "btn btn-sm", disabled: repository.is_empty(),
                                onclick: move |_| save.call(Change::Issues(repository.clone())),
                                "Allow issue titles"
                            }
                        }
                    }
                } else {
                    p { class: "text-xs text-base-content/60",
                        "The host receives your Password as a bearer token over HTTPS. Only bind an API you trust."
                    }
                    label { class: "text-xs", "API hostname"
                        input { id: "proxy-host", class: "input w-full", placeholder: "api.example.com",
                            disabled: first.is_some(), value: if first.is_some() { bound_host.clone() } else { hostname() },
                            oninput: move |e| hostname.set(e.value()) }
                    }
                    label { class: "text-xs", "Exact GET path"
                        input { id: "proxy-path", class: "input w-full", placeholder: "/v1/items",
                            value: path(), oninput: move |e| path.set(e.value()) }
                    }
                    label { class: "text-xs", "JSON fields to return, separated by commas"
                        input { id: "proxy-fields", class: "input w-full", placeholder: "success, items[].name",
                            value: fields(), oninput: move |e| fields.set(e.value()) }
                    }
                    button { class: "btn btn-sm self-start",
                        disabled: (first.is_none() && hostname().trim().is_empty()) || path().trim().is_empty() || fields().trim().is_empty(),
                        onclick: move |_| save.call(Change::Custom), "Bind endpoint"
                    }
                }
                if let Some(name) = issues {
                    SavedAction {
                        vault_id, id,
                        operation: BrokerRequest::Github { repo: name.to_owned(), issue: 0 },
                        label: "GitHub issue title", command: "github issue get {name} NUMBER",
                        on_remove: move |_| save.call(Change::RemoveIssues),
                    }
                }
                for policy in policies {
                    {
                        let (label, command) = match policy.preset() {
                            Some(Preset::CloudflareVerify) => ("Verify token", "cloudflare verify".into()),
                            Some(Preset::CloudflareZones) => ("List zone names", "cloudflare zones list".into()),
                            Some(Preset::GithubRepo(name)) => ("Repository details", format!("github repo get {name}")),
                            None => ("Custom GET", format!("{} GET {}", policy.host, policy.path)),
                        };
                        let path = policy.path.clone();
                        rsx! {
                            SavedAction {
                                key: "{policy.host}{policy.path}", vault_id, id,
                                operation: BrokerRequest::Get { host: policy.host.clone(), path: path.clone() },
                                label: format!("{label} · {}", policy.fields.join(", ")), command,
                                on_remove: move |_| save.call(Change::Remove(path.clone())),
                            }
                        }
                    }
                }
            } else if mode == AgentAccess::Environment {
                p { class: "text-xs text-base-content/60",
                    "Each riegel run needs approval. The command can read and store the approved values."
                }
            }
        }
    }
}

#[component]
fn SavedAction(
    vault_id: Uuid,
    id: Uuid,
    operation: BrokerRequest,
    label: String,
    command: String,
    on_remove: EventHandler<()>,
) -> Element {
    let mut issue = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let toast: Toast = use_context();
    let needs_number = matches!(operation, BrokerRequest::Github { .. });
    let number = issue().parse::<u64>().unwrap_or_default();
    #[cfg(target_os = "macos")]
    let broker: crate::Broker = use_context();
    #[cfg(not(target_os = "macos"))]
    let broker: crate::Broker = |_| Err((125, "Testing needs the signed Mac app."));
    let test = move |_| {
        if busy() {
            return;
        }
        let mut op = operation.clone();
        if let BrokerRequest::Github { issue, .. } = &mut op {
            *issue = number;
        }
        let request = BrokerRequest::Test {
            vault: vault_id,
            entry: id,
            operation: Box::new(op),
        };
        busy.set(true);
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || broker(&request)).await;
            busy.set(false);
            match result {
                Ok(Ok(reply)) if reply == "ok" => toast.ok("Connection verified"),
                Ok(Err((1, _))) => toast.err("Check the token, permissions, and response fields."),
                Ok(Err((_, message))) => toast.err(message),
                _ => toast.err("Connection test failed"),
            }
        });
    };
    rsx! {
        div { class: "flex flex-col gap-2 rounded-lg bg-base-200 p-3",
            p { class: "text-xs font-medium break-all", "{label}" }
            p { class: "text-sm font-mono break-all", "riegel request {command}" }
            div { class: "flex flex-wrap gap-2",
                if needs_number {
                    input { class: "input input-sm w-24", placeholder: "Issue #", aria_label: "Issue number to test",
                        value: issue(), oninput: move |e| issue.set(e.value()) }
                }
                button { class: "btn btn-sm", disabled: busy() || (needs_number && number == 0),
                    onclick: test, if busy() { "Testing…" } else { "Test connection" }
                }
                button { class: "btn btn-sm btn-ghost", disabled: busy(), onclick: move |_| on_remove.call(()), "Remove" }
            }
        }
    }
}
