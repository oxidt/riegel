mod blog;
mod docs;
mod legal_notice;
mod privacy_policy;

use chrono::NaiveDate;
use topcoat::{
    Result,
    asset::{Asset, AssetBundle, AssetConfig, RouterBuilderAssetExt, asset},
    context::{Cx, context},
    font::{Font, font},
    router::{
        Body, Next, Router, RouterBuilderDiscoverExt, Slot, StatusCode, error::NotFoundError, href,
        layer, layout, module_router, not_found, page, response::Response,
    },
    runtime::{Event, RuntimeLayer, link_attrs, prefetch_mode, shard, signal},
    view::{View, component, error_boundary, view},
};

use crate::{
    config::Site,
    content::{Article, Content},
};

const MARK: Asset = asset!("assets/mark.svg");
const ICON: Asset = asset!("assets/icon-light.svg");
const SOCIAL: Asset = asset!("assets/social.png");
const STYLES: Asset = asset!("assets/site.css");
const COPY: Asset = asset!("assets/copy.js");
const SHOT_LIST: Asset = asset!("assets/shots/02-list.png");
const SHOT_DETAIL: Asset = asset!("assets/shots/03-detail-otp.png");
const SHOT_HISTORY: Asset = asset!("assets/shots/40-history-list.png");
const SHOT_DEVICES: Asset = asset!("assets/shots/33-devices.png");
const SHOT_IOS: Asset = asset!("assets/shots/ios-list.png");
const GEIST: Font = font! {
    "Geist",
    @font-face {
        src: url(asset!("assets/fonts/geist.ttf")) format("truetype");
        font-weight: 100 900;
        font-display: swap;
    }
};
const NEWSREADER: Font = font! {
    "Newsreader",
    @font-face {
        src: url(asset!("assets/fonts/newsreader.woff2")) format("woff2");
        font-weight: 200 800;
        font-display: swap;
    }
};

/// Hero workflows: tab label, command, sheet label, what the user sees, footnote.
struct Workflow {
    label: &'static str,
    command: &'static str,
    sheet_label: &'static str,
    sheet: &'static str,
    note: &'static str,
}

const WORKFLOWS: [Workflow; 4] = [
    Workflow {
        label: "Agent request",
        command: "riegel request github issue get acme/shop 42",
        sheet_label: "Approval request",
        sheet: "Read the title of GitHub issue acme/shop#42 from api.github.com using the proxy token in vault \"Personal\"",
        note: "The agent receives only the issue title. The signed Mac broker sends the token to GitHub.",
    },
    Workflow {
        label: "E2EE sync",
        command: "riegel sync pair --qr",
        sheet_label: "On the new device",
        sheet: "Scan the code on your iPhone or paste it on another Mac, then confirm the 6 digits the new device shows.",
        note: "Your own S3 bucket with conditional writes · per-device HPKE P-256 keys · removing a device rotates the sync key",
    },
    Workflow {
        label: "History & restore",
        command: "riegel history GitHub && riegel restore GitHub --to 2",
        sheet_label: "Result",
        sheet: "GitHub's fields are set back to what change 2 set. The restore itself becomes a new change in the history.",
        note: "Newest versions of every field · deleted entries restorable for 90 days · set-aside changes never lost",
    },
    Workflow {
        label: "Touch ID & YubiKey",
        command: "riegel biometric enable && riegel yubikey add blue",
        sheet_label: "Result",
        sheet: "Vault key stored behind Touch ID (current fingerprints only). YubiKey \"blue\" registered as a hardware fallback.",
        note: "Data Protection Keychain on macOS · Face ID on iPhone · a cancelled prompt never silently downgrades",
    },
];

/// Desktop screenshot tabs: label, caption, alt text.
const SHOTS: [(&str, &str, &str); 4] = [
    (
        "Vault",
        "Multi-vault sidebar, instant search and the All Vaults view.",
        "Riegel desktop app showing vault entries and search",
    ),
    (
        "OTP & details",
        "Entry details with a live one-time code, copied values cleared after 30 seconds.",
        "Riegel desktop app showing entry details and a live one-time code",
    ),
    (
        "History",
        "Every change per field, with the device that made it and one-click restore.",
        "Riegel desktop app showing the history of an entry",
    ),
    (
        "Devices",
        "The devices of a synced vault. Removing one rotates the sync key it never gets.",
        "Riegel desktop app listing the devices of a synced vault",
    ),
];

pub fn router(site: Site, content: Content) -> Router {
    module_router!()
        .discover()
        .assets(AssetBundle::load().expect("Asset bundle; run `topcoat asset bundle`"))
        .with(site)
        .with(content)
        .layer(RuntimeLayer::new())
        .build()
}

pub fn site(cx: &Cx) -> &Site {
    context::<Site>(cx)
}

pub fn content(cx: &Cx) -> &Content {
    context::<Content>(cx)
}

// Every URL nothing else serves becomes a NotFoundError, rendered by `root`.
not_found!("/");

#[layer("/")]
async fn security_headers(cx: &Cx, body: Body, next: Next<'_>) -> Result<Response> {
    let mut response = next.run(cx, body).await?;
    let headers = response.headers_mut();
    headers
        .entry("x-content-type-options")
        .or_insert("nosniff".parse()?);
    headers
        .entry("referrer-policy")
        .or_insert("strict-origin-when-cross-origin".parse()?);
    Ok(response)
}

/// Pages render their own `shell`, so each owns its metadata. The root layout
/// only turns a missing page into the 404 view.
#[layout]
async fn root(cx: &Cx, slot: Slot<'_>) -> Result<impl View> {
    Ok(view! {
        error_boundary(
            fallback: |error| {
                if error.downcast_ref::<NotFoundError>().is_none() {
                    return Err(error);
                }
                Ok(
                    view! {
                        (StatusCode::NOT_FOUND)
                        shell(
                            meta: Meta::new(
                                "Page not found",
                                "There is nothing at this address.",
                                "/404",
                            ).noindex(),
                            <section class="wrap page-heading">
                                <p class="eyebrow">"404 / LOCKED OUT"</p>
                                <h1>"Nothing behind this door."</h1>
                                <p>
                                    "The page may have moved, or the address might be a little off."
                                </p>
                                <a class="button" (link_attrs(cx, "/", prefetch_mode(cx)))>
                                    "Back to home ↗"
                                </a>
                            </section>
                        )
                    },
                )
            },
            (slot)
        )
    })
}

#[derive(Clone, Copy, PartialEq)]
pub enum Section {
    Other,
    Docs,
    Blog,
}

pub struct Meta {
    title: String,
    description: String,
    path: String,
    section: Section,
    noindex: bool,
    article: Option<(NaiveDate, String)>,
}

impl Meta {
    pub fn new(
        title: impl Into<String>,
        description: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Self {
            title: title.into(),
            description: description.into(),
            path: path.into(),
            section: Section::Other,
            noindex: false,
            article: None,
        }
    }
    pub fn section(mut self, section: Section) -> Self {
        self.section = section;
        self
    }
    pub fn noindex(mut self) -> Self {
        self.noindex = true;
        self
    }
    pub fn article(mut self, article: &Article) -> Self {
        self.article = article.date.zip(article.author.clone());
        self
    }
}

/// The document, header and footer around every page.
#[component]
pub async fn shell(
    cx: &Cx,
    meta: Meta,
    #[default] child: topcoat::view::Child<'_>,
) -> Result<impl View> {
    let site = site(cx);
    let title = format!("{} | {}", meta.title, site.name);
    let canonical = site.absolute(&meta.path);
    let social = site.absolute(&context::<AssetConfig>(cx).resolve(cx, SOCIAL));
    let section = meta.section;
    let current = move |s: Section| (section == s).then_some("page");
    Ok(view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>(&title)</title>
                <meta name="description" content=(&meta.description)>
                <meta name="theme-color" content="#ffffff">
                <meta
                    name="robots"
                    content=(if meta.noindex {
                        "noindex, follow"
                    } else {
                        "index, follow"
                    })
                >
                <link rel="canonical" href=(&canonical)>
                <meta property="og:title" content=(&title)>
                <meta property="og:description" content=(&meta.description)>
                <meta property="og:url" content=(&canonical)>
                <meta property="og:site_name" content=(&site.name)>
                <meta
                    property="og:type"
                    content=(if meta.article.is_some() { "article" } else { "website" })
                >
                <meta property="og:image" content=(&social)>
                <meta property="og:image:alt" content=(&site.name)>
                <meta name="twitter:card" content="summary_large_image">
                <meta name="twitter:title" content=(&title)>
                <meta name="twitter:description" content=(&meta.description)>
                <meta name="twitter:image" content=(&social)>
                if let Some((date, author)) = &meta.article {
                    <meta
                        property="article:published_time"
                        content=(format!("{date}T00:00:00Z"))
                    >
                    <meta name="author" content=(author)>
                }
                <link
                    rel="alternate"
                    type="application/rss+xml"
                    title=(format!("{} changelog", site.name))
                    href="/rss.xml"
                >
                <link rel="icon" type="image/svg+xml" href=(MARK)>
                topcoat::font::link(font: GEIST)
                topcoat::font::link(font: NEWSREADER)
                <link rel="stylesheet" href=(STYLES)>
                <script src=(COPY) defer=(true)></script>
                topcoat::runtime::script()
                topcoat::dev::script()
            </head>
            <body>
                <a class="skip" href="#content">"Skip to content"</a>
                <header class="header wrap">
                    <a class="brand" (link_attrs(cx, href!(page), prefetch_mode(cx)))>
                        <img
                            class="brand-icon"
                            src=(ICON)
                            alt=""
                            width="30"
                            height="30"
                        >
                        (&site.name)
                    </a>
                    <nav aria-label="Main navigation">
                        <a
                            (link_attrs(cx, "/docs", prefetch_mode(cx)))
                            aria-current=(current(Section::Docs))
                        >
                            "Docs"
                        </a>
                        <a href="/#agents">"Agents"</a>
                        <a href="/#split">"Riegel & Enveil"</a>
                        <a
                            (link_attrs(cx, href!(blog::page), prefetch_mode(cx)))
                            aria-current=(current(Section::Blog))
                        >
                            "Changelog"
                        </a>
                    </nav>
                    <a class="button header-cta" href=(&site.repo_href)>
                        "GitHub"
                        <span>"↗"</span>
                    </a>
                </header>
                <main id="content">(child)</main>
                <footer class="site-footer wrap">
                    <div>
                        <a
                            class="brand"
                            (link_attrs(cx, href!(page), prefetch_mode(cx)))
                        >
                            <img src=(MARK) alt="" width="20" height="20">
                            (&site.name)
                        </a>
                        <p>(&site.footer_note)</p>
                    </div>
                    <nav aria-label="Footer navigation">
                        <a href=(&site.repo_href)>"GitHub ↗"</a>
                        <a href=(&site.enveil_href)>"Enveil →"</a>
                        <a href="/rss.xml">"RSS ↗"</a>
                        <a href="/legal-notice">"Impressum"</a>
                        <a href="/privacy-policy">"Privacy"</a>
                    </nav>
                </footer>
            </body>
        </html>
    })
}

/// Search box over docs and changelog. Typing re-renders `search_results` on
/// the server; no WASM, no client build.
#[component]
pub async fn search(cx: &Cx, placeholder: &str) -> Result<impl View> {
    let query = signal(cx, String::new);
    Ok(view! {
        <div class="search">
            <input
                type="search"
                aria-label="Search"
                placeholder=(placeholder)
                :value=$(query.get())
                @input=$(|e: Event| query.set(e.target.value))
            >
            search_results(query: $(query.get()))
        </div>
    })
}

#[shard]
async fn search_results(cx: &Cx, query: String) -> Result<impl View> {
    // Shard endpoints are public: the query is untrusted input.
    let hits = content(cx).search(&query.chars().take(100).collect::<String>());
    Ok(view! {
        if !hits.is_empty() {
            <ul class="search-results">
                for hit in hits {
                    <li>
                        <a (link_attrs(cx, &hit.href, prefetch_mode(cx)))>
                            <span class="eyebrow">(hit.kind)</span>
                            <strong>(&hit.title)</strong>
                            <span>(&hit.description)</span>
                        </a>
                    </li>
                }
            </ul>
        } else if query.trim().chars().count() >= 2 {
            <p class="search-results empty">"Nothing found."</p>
        }
    })
}

#[component]
pub async fn post_row(cx: &Cx, article: &Article) -> Result<impl View> {
    let date = article.date.expect("published posts have a date");
    let href = href!(blog::post::page, blog::post::slug: &article.slug).resolve(cx);
    Ok(view! {
        <article class="post-row">
            <div class="post-date">
                <time datetime=(date.to_string())>
                    (date.format("%b %d, %Y").to_string())
                </time>
                <span>
                    (article.minutes)
                    " min read"
                </span>
            </div>
            <a class="post-link" (link_attrs(cx, &href, prefetch_mode(cx)))>
                <h3>(&article.title)</h3>
                <p>(&article.description)</p>
            </a>
            <a
                class="post-arrow"
                (link_attrs(cx, &href, prefetch_mode(cx)))
                aria-label=(format!("Read {}", article.title))
            >
                "↗"
            </a>
        </article>
    })
}

#[page]
pub async fn page(cx: &Cx) -> Result<impl View> {
    let site = site(cx);
    let posts = &content(cx).posts;
    // Tabs switch in the browser without a round-trip.
    let workflow = signal(cx, || 0usize);
    let shot = signal(cx, || 1usize);
    let shot_assets = [SHOT_LIST, SHOT_DETAIL, SHOT_HISTORY, SHOT_DEVICES];
    Ok(view! {
        shell(
            meta: Meta::new(
                "Local password manager for Mac and iPhone",
                &site.description,
                "/",
            ),
            <section class="hero dotted">
                <div class="wrap hero-copy">
                    <p class="pill">
                        <span class="status-dot"></span>
                        (&site.tagline)
                    </p>
                    <h1>
                        (&site.hero_title)
                        <span class="muted-line">(&site.hero_subtitle)</span>
                    </h1>
                    <p class="lede">(&site.hero_description)</p>
                    <div class="actions">
                        <a
                            class="button"
                            (link_attrs(cx, &site.cta_href, prefetch_mode(cx)))
                        >
                            (&site.cta_label)
                            <span>"→"</span>
                        </a>
                        <a class="button ghost" href="/docs/agents">"Agent setup"</a>
                        <a class="text-link" href="/docs/security">
                            "Security model →"
                        </a>
                    </div>
                </div>
                <div class="wrap showcase">
                    <div class="switch" role="tablist" aria-label="Riegel workflows">
                        for (i, w) in WORKFLOWS.iter().enumerate() {
                            <button
                                type="button"
                                role="tab"
                                :aria-selected=$(if workflow.get() == i {
                                    "true"
                                } else {
                                    "false"
                                })
                                @click=$(|_e: Event| workflow.set(i))
                            >
                                (w.label)
                            </button>
                        }
                    </div>
                    <div class="window terminal">
                        <div class="window-bar" aria-hidden="true">
                            <span class="dots">
                                <i></i>
                                <i></i>
                                <i></i>
                            </span>
                            <span class="url">"Terminal: ~/workspace/shop"</span>
                        </div>
                        for (i, w) in WORKFLOWS.iter().enumerate() {
                            <div class="terminal-body" :hidden=$(workflow.get() != i)>
                                <p class="command">
                                    <span class="prompt">"$ "</span>
                                    (w.command)
                                </p>
                                <div class="sheet">
                                    <p class="eyebrow">(w.sheet_label)</p>
                                    <p>(w.sheet)</p>
                                </div>
                                <p class="terminal-note">(w.note)</p>
                            </div>
                        }
                    </div>
                </div>
            </section>
            <section class="section wrap">
                <div class="section-heading split">
                    <div>
                        <p class="eyebrow">"MAC · IPHONE · BROWSER · CLI"</p>
                        <h2>"Inside the Mac and iPhone apps."</h2>
                    </div>
                    <div
                        class="switch small"
                        role="tablist"
                        aria-label="App screenshots"
                    >
                        for (i, s) in SHOTS.iter().enumerate() {
                            <button
                                type="button"
                                role="tab"
                                :aria-selected=$(if shot.get() == i {
                                    "true"
                                } else {
                                    "false"
                                })
                                @click=$(|_e: Event| shot.set(i))
                            >
                                (s.0)
                            </button>
                        }
                    </div>
                </div>
                <div class="shots">
                    <figure class="shot-desktop">
                        for (i, s) in SHOTS.iter().enumerate() {
                            <div :hidden=$(shot.get() != i)>
                                <div class="shot-frame">
                                    <img src=(shot_assets[i]) alt=(s.2) loading="lazy">
                                </div>
                                <figcaption>(s.1)</figcaption>
                            </div>
                        }
                    </figure>
                    <figure class="shot-phone">
                        <div class="shot-frame">
                            <img
                                src=(SHOT_IOS)
                                alt="Riegel iPhone app listing vault entries"
                                loading="lazy"
                            >
                        </div>
                        <figcaption>
                            "Native SwiftUI iPhone app with Face ID, AutoFill, passkeys and QR pairing."
                        </figcaption>
                    </figure>
                </div>
            </section>
            <section class="section wrap" id="features">
                <div class="section-heading">
                    <p class="eyebrow">"ADVANTAGES"</p>
                    <h2>"What stays in your vault?"</h2>
                    <p class="lede">
                        "Use Riegel offline, or sync your devices through your own S3 bucket."
                    </p>
                </div>
                <div class="features">
                    for (i, feature) in site.features.iter().enumerate() {
                        <article>
                            <span class="number">(format!("{:02}", i + 1))</span>
                            <h3>(&feature.title)</h3>
                            <p>(&feature.description)</p>
                        </article>
                    }
                </div>
            </section>
            <section class="band" id="agents">
                <div class="wrap two-col">
                    <div>
                        <p class="eyebrow">"SECRETS FOR CODING AGENTS"</p>
                        <h2>"Choose what the agent receives."</h2>
                        <p class="lede">
                            "Choose Proxy only to let an agent read a GitHub issue title. Riegel sends the token to GitHub after approval. Choose Environment for trusted commands that need the secret itself."
                        </p>
                        <ul class="checks">
                            <li>
                                <strong>"Exact binary resolution. "</strong>
                                "PATH is resolved before the approval opens; the sheet shows that full path and runs exactly that file."
                            </li>
                            <li>
                                <strong>"Anti-spoofing. "</strong>
                                "Right-to-left overrides, zero-width characters, quotes and overlong commands are refused before any prompt appears."
                            </li>
                            <li>
                                <strong>"Hard time limit. "</strong>
                                "The command runs in its own process group. When --for expires or the command exits, Riegel stops the processes still in that group."
                            </li>
                            <li>
                                <strong>"No silent fallback. "</strong>
                                "A cancelled or failed approval ends the run (exit 126) and never downgrades to a weaker check."
                            </li>
                        </ul>
                        <a
                            class="text-link"
                            (link_attrs(cx, "/docs/agents", prefetch_mode(cx)))
                        >
                            "How agent access works →"
                        </a>
                    </div>
                    <div class="card">
                        <p class="eyebrow">"APPROVAL FLOW"</p>
                        <ol class="steps">
                            <li>
                                <strong>
                                    "Select Environment for the entry on this Mac"
                                </strong>
                                <code>
                                    "riegel run --for 10m --env CF_TOKEN=dns-ops -- flarectl …"
                                </code>
                            </li>
                            <li>
                                <strong>"The vault stays locked while you review"</strong>
                                <span>
                                    "Touch ID or a YubiKey window shows the entry, variable, vault, full binary path, arguments, folder and time limit."
                                </span>
                            </li>
                            <li>
                                <strong>"The command receives the approved fields"</strong>
                                <span>
                                    "The command starts with a fixed PATH and the approved fields. Riegel masks literal copies in stdout and stderr. The command can still send the values elsewhere."
                                </span>
                            </li>
                        </ol>
                    </div>
                </div>
            </section>
            <section class="section wrap" id="relay">
                <div class="two-col">
                    <div class="phone-card">
                        <div class="phone">
                            <p class="phone-app">
                                <img src=(ICON) alt="" width="18" height="18">
                                "Riegel · now"
                            </p>
                            <p class="phone-title">"Approval request from Mac mini"</p>
                            <p class="phone-body">
                                "Mac mini wants \"Stripe key\" password as STRIPE_KEY from the vault \"Personal\" for \"/opt/homebrew/bin/bun run deploy\" in \"/Users/…/shop\" for 10 minutes."
                            </p>
                            <div class="phone-actions">
                                <span>"Deny"</span>
                                <span class="approve">"Approve with Face ID"</span>
                            </div>
                        </div>
                    </div>
                    <div>
                        <p class="pill soon">
                            <span class="status-dot"></span>
                            "Coming soon · in development"
                        </p>
                        <h2>"Approve on your iPhone. Sync the moment you save."</h2>
                        <p class="lede">
                            "A small, self-hostable relay lets riegel run ask your iPhone when your Mac's vault is locked, and tells your other devices the moment a vault changes."
                        </p>
                        <ul class="checks">
                            <li>
                                <strong>"Your phone writes the sentence. "</strong>
                                "The request travels as structured fields. The iPhone rebuilds what you approve with the same rules as the Mac."
                            </li>
                            <li>
                                <strong>"The relay can't read anything. "</strong>
                                "Requests are encrypted to your phone and signed by your Mac. The relay never holds a vault key, and unknown senders never cause a notification."
                            </li>
                            <li>
                                <strong>"Instant sync. "</strong>
                                "Open devices get a \"vault changed\" signal and sync at once. Your S3 bucket stays the only place vault data lives."
                            </li>
                        </ul>
                        <a
                            class="text-link"
                            (link_attrs(cx, "/docs/relay", prefetch_mode(cx)))
                        >
                            "Read the relay preview →"
                        </a>
                    </div>
                </div>
            </section>
            <section class="band" id="split">
                <div class="wrap">
                    <div class="section-heading">
                        <p class="eyebrow">
                            "ARCHITECTURE · TWO VAULTS, ZERO COMPROMISE"
                        </p>
                        <h2>
                            "Riegel for your logins & ops. Enveil for your apps & Kubernetes."
                        </h2>
                        <p class="lede wide">
                            "Personal credentials and production app secrets have opposite trust models. Keeping them apart gives each side the security boundary it needs, and removes circular break-glass dependencies."
                        </p>
                    </div>
                    <div class="vaults">
                        <article class="vault primary">
                            <p class="eyebrow">"PERSONAL & OPS"</p>
                            <h3>"Riegel"</h3>
                            <p class="vault-sub">
                                "Local-first · zero-knowledge · human presence"
                            </p>
                            <p>
                                "Owned by a person, unlocked on hardware you hold, usable even when your servers and clusters are offline."
                            </p>
                            <ul>
                                <li>"Personal logins, passkeys and one-time codes"</li>
                                <li>
                                    "Break-glass secrets: Enveil's ENCRYPTION_KEY, cluster admin, DNS and registrar, cloud root keys"
                                </li>
                                <li>
                                    "Safari, Mac apps, iPhone AutoFill and the Chromium extension"
                                </li>
                                <li>
                                    "Ad-hoc agent ops, approved with Touch ID or a YubiKey"
                                </li>
                            </ul>
                            <code>
                                "riegel run --for 5m --env KUBE_TOKEN=prod-ops -- kubectl …"
                            </code>
                        </article>
                        <article class="vault">
                            <p class="eyebrow">"APPS, K8S & AGENTS"</p>
                            <h3>"Enveil"</h3>
                            <p class="vault-sub">
                                "Self-hosted server · scoped machine identities · proxy mode"
                            </p>
                            <p>
                                "Built for software, CI pipelines and unattended agents that need versioned environment secrets, read budgets, OIDC and credential-injecting proxies."
                            </p>
                            <ul>
                                <li>
                                    "Project environments (dev, staging, prod) with protected-env locks"
                                </li>
                                <li>
                                    "CI and Kubernetes workloads via OIDC trust policies, no stored tokens"
                                </li>
                                <li>
                                    "enveil run --proxy: the agent gets placeholders, the server injects values only on allowed hosts"
                                </li>
                                <li>
                                    "Read budgets, a central audit trail, rollback and 30-day undelete"
                                </li>
                            </ul>
                            <a class="text-link" href=(&site.enveil_href)>
                                "Compare Riegel and Enveil →"
                            </a>
                        </article>
                    </div>
                    <div class="compare">
                        <table>
                            <thead>
                                <tr>
                                    <th>""</th>
                                    <th>"Riegel"</th>
                                    <th>"Enveil"</th>
                                </tr>
                            </thead>
                            <tbody>
                                <tr>
                                    <td>"Custody"</td>
                                    <td>
                                        "Zero-knowledge local vault; the bucket sees ciphertext only"
                                    </td>
                                    <td>
                                        "Self-hosted server with per-project envelope encryption"
                                    </td>
                                </tr>
                                <tr>
                                    <td>"Unlock & auth"</td>
                                    <td>"Touch ID, Face ID, YubiKey, master password"</td>
                                    <td>
                                        "Browser login with passkeys, scoped machine tokens, OIDC"
                                    </td>
                                </tr>
                                <tr>
                                    <td>"Agents"</td>
                                    <td>
                                        "Approved API reads or credentials for a trusted command"
                                    </td>
                                    <td>
                                        "enveil run --proxy: unattended, proxy-only injection"
                                    </td>
                                </tr>
                                <tr>
                                    <td>"Break-glass"</td>
                                    <td>"Works fully offline; holds Enveil's own keys"</td>
                                    <td>"Online policy engine for apps, CI and pods"</td>
                                </tr>
                                <tr>
                                    <td>"Recovery"</td>
                                    <td>
                                        "Field history, 90-day Recently deleted, local Set aside"
                                    </td>
                                    <td>"Append-only versions, rollback, 30-day undelete"</td>
                                </tr>
                            </tbody>
                        </table>
                    </div>
                </div>
            </section>
            <section class="section wrap" id="security">
                <div class="section-heading">
                    <p class="eyebrow">"SECURITY MODEL"</p>
                    <h2>"Auditable cryptography and honest limits."</h2>
                    <p class="lede">
                        "Claims in the sync protocol and threat model map to automated tests, and accepted limits are documented up front."
                    </p>
                </div>
                <div class="features four">
                    <article>
                        <p class="eyebrow">"AT REST"</p>
                        <h3>"Argon2id + AES-256-GCM"</h3>
                        <p>
                            "A random 256-bit key per device, wrapped by Argon2id (64 MiB). Versioned labels stop swapped files."
                        </p>
                    </article>
                    <article>
                        <p class="eyebrow">"IN SYNC"</p>
                        <h3>"HPKE (RFC 9180, P-256)"</h3>
                        <p>
                            "Per-device keys wrap versioned sync epochs, with conditional writes and 4 KiB padding."
                        </p>
                    </article>
                    <article>
                        <p class="eyebrow">"IN THE BROWSER"</p>
                        <h3>"Signed-caller checks"</h3>
                        <p>
                            "The native host checks the calling browser's code signature before Touch ID is ever offered."
                        </p>
                    </article>
                    <article>
                        <p class="eyebrow">"IN MEMORY"</p>
                        <h3>"Zeroized & auto-locked"</h3>
                        <p>
                            "Keys zeroed on drop, idle lock on desktop and iPhone, copied values cleared after 30 seconds."
                        </p>
                    </article>
                </div>
                <p class="center">
                    <a
                        class="text-link"
                        (link_attrs(cx, "/docs/security", prefetch_mode(cx)))
                    >
                        "Read the security model →"
                    </a>
                </p>
            </section>
            <section class="band" id="setup">
                <div class="wrap two-col">
                    <div>
                        <p class="eyebrow">"QUICKSTART (MACOS)"</p>
                        <h2>"Try a throwaway vault."</h2>
                        <p class="lede">
                            "Use Bash or Zsh with Rust and the Xcode command line tools. Choose a throwaway password. Run riegel-dev-off when you finish to delete the demo vault."
                        </p>
                        <div class="actions left">
                            <a
                                class="button"
                                (link_attrs(cx, "/docs/getting-started", prefetch_mode(cx)))
                            >
                                "Getting started"
                                <span>"→"</span>
                            </a>
                            <a class="button ghost" href=(&site.repo_href)>
                                "View source ↗"
                            </a>
                        </div>
                    </div>
                    <div class="code">
                        <button class="copy" type="button">"Copy"</button>
                        <pre>
                            "git clone https://github.com/oxidt/riegel.git\ncd riegel\nsource scripts/dev-env.sh\nriegel-dev init\nriegel-dev add Example --url https://example.com -u demo --generate\nriegel-dev list"
                        </pre>
                    </div>
                </div>
            </section>
            if !posts.is_empty() {
                <section class="section wrap">
                    <div class="section-heading split">
                        <div>
                            <p class="eyebrow">"CHANGELOG"</p>
                            <h2>"What's new."</h2>
                        </div>
                        <a
                            class="button ghost"
                            (link_attrs(cx, href!(blog::page), prefetch_mode(cx)))
                        >
                            "All releases →"
                        </a>
                    </div>
                    <div class="post-list">
                        for article in posts.iter().take(3) {
                            post_row(article: article)
                        }
                    </div>
                </section>
            }
            <section class="cta dotted">
                <div class="wrap">
                    <h2>"Keep your keys in your hands."</h2>
                    <p class="lede">
                        "This source preview has no published independent security audit. Try it with a disposable vault."
                    </p>
                    <div class="actions">
                        <a
                            class="button"
                            (link_attrs(cx, &site.cta_href, prefetch_mode(cx)))
                        >
                            (&site.cta_label)
                            <span>"→"</span>
                        </a>
                        <a class="button ghost" href=(&site.repo_href)>"GitHub ↗"</a>
                    </div>
                </div>
            </section>
        )
    })
}
