pub mod post;

use topcoat::{
    Result,
    context::Cx,
    router::{href, page, query_params},
    runtime::{link_attrs, prefetch_mode},
    view::{View, view},
};

use super::{Meta, Section, content, post_row, search, shell};

#[query_params(error = bad_request)]
struct BlogQuery {
    tag: Option<String>,
}

#[derive(serde::Serialize)]
pub(super) struct TagQuery<'a> {
    pub(super) tag: &'a str,
}

#[page]
pub async fn page(cx: &Cx) -> Result<impl View> {
    let content = content(cx);
    let tag = query_params::<BlogQuery>(cx)?.tag.as_deref();
    let posts: Vec<_> = content
        .posts
        .iter()
        .filter(|a| tag.is_none_or(|t| a.tags.iter().any(|x| x == t)))
        .collect();
    let mut meta = Meta::new(
        "Changelog",
        "Release notes, milestones, and previews from building Riegel.",
        "/blog",
    )
    .section(Section::Blog);
    if tag.is_some() {
        meta = meta.noindex();
    }
    Ok(view! {
        shell(
            meta: meta,
            <div class="kit-toolbar wrap">
                <a class="text-link" (link_attrs(cx, href!(page), prefetch_mode(cx)))>
                    "Changelog ↗"
                </a>
                search(placeholder: "Search docs and changelog")
            </div>
            <section class="wrap section">
                <div class="page-heading">
                    <p class="eyebrow">"CHANGELOG"</p>
                    <h1>"What's new in Riegel."</h1>
                    <p>
                        "Notable changes, security milestones, and previews of upcoming work."
                    </p>
                </div>
                <nav class="tags" aria-label="Filter posts by tag">
                    <a
                        (link_attrs(cx, href!(page), prefetch_mode(cx)))
                        aria-current=(tag.is_none().then_some("page"))
                    >
                        "All entries"
                    </a>
                    for name in content.tags() {
                        <a
                            (link_attrs(
                                cx,
                                href!(page).query(TagQuery { tag: name }),
                                prefetch_mode(cx),
                            ))
                            aria-current=((tag == Some(name)).then_some("page"))
                        >
                            (name)
                        </a>
                    }
                </nav>
                <div class="post-list">
                    for article in &posts {
                        post_row(article: article)
                    }
                </div>
                if posts.is_empty() {
                    <p class="empty">
                        "No entries with this tag yet. "
                        <a (link_attrs(cx, href!(page), prefetch_mode(cx)))>
                            "Browse all entries."
                        </a>
                    </p>
                }
                <a class="text-link rss-link" href="/rss.xml">
                    "Follow the changelog via RSS ↗"
                </a>
            </section>
        )
    })
}
