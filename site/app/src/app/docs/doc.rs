use topcoat::{
    Result,
    context::Cx,
    router::{CatchAllSegments, error::RouterErrorExt, module_param, page},
    runtime::{Event, link_attrs, prefetch_mode, signal},
    view::{Unescaped, View, view},
};

use crate::app::{Meta, Section, content, search, shell};

// Turns this module's URL segment into the rest of the path: /docs/{*doc_path}.
module_param!(*doc_path);

#[page]
pub async fn page(cx: &Cx) -> Result<impl View> {
    let segments: CatchAllSegments<'_> = doc_path(cx);
    let slug = segments.collect::<Vec<_>>().join("/");
    let content = content(cx);
    let doc = content.doc(&slug).ok_or_not_found()?;
    let i = content
        .docs
        .iter()
        .position(|d| d.slug == doc.slug)
        .expect("listed doc");
    let prev = i.checked_sub(1).and_then(|i| content.docs.get(i));
    let next = content.docs.get(i + 1);
    // Mobile-only toggle; runs in the browser without a round-trip.
    let menu = signal(cx, || false);
    let meta = Meta::new(&doc.title, &doc.description, format!("/docs/{}", doc.slug))
        .section(Section::Docs);
    Ok(view! {
        shell(
            meta: meta,
            <div class="kit-toolbar wrap">
                <button
                    class="docs-menu button"
                    type="button"
                    :aria-expanded=$(if menu.get() { "true" } else { "false" })
                    @click=$(|_e: Event| menu.set(!menu.get()))
                >
                    "Browse docs"
                </button>
                <span class="eyebrow">"DOCUMENTATION"</span>
                search(placeholder: "Search docs and changelog")
            </div>
            <div class="docs-layout wrap">
                <aside
                    class="docs-sidebar"
                    :data-open=$(if menu.get() { "true" } else { "false" })
                >
                    for group in &content.groups {
                        <p class="eyebrow">(&group.name)</p>
                        <nav aria-label=(&group.name)>
                            for d in group.slugs.iter().filter_map(|s| content.doc(s)) {
                                <a
                                    (link_attrs(
                                        cx,
                                        format!("/docs/{}", d.slug),
                                        prefetch_mode(cx),
                                    ))
                                    aria-current=((d.slug == doc.slug).then_some("page"))
                                >
                                    (&d.title)
                                </a>
                            }
                        </nav>
                    }
                </aside>
                <article class="doc-article">
                    <h1>(&doc.title)</h1>
                    <p class="article-description">(&doc.description)</p>
                    // Rendered from repository Markdown, which only authors can change.
                    <div class="prose">
                        (Unescaped::new_unchecked(doc.html.clone()))
                    </div>
                    <nav class="doc-pagination" aria-label="Guide pages">
                        match prev {
                            Some(p) => <a
                                (link_attrs(
                                    cx,
                                    format!("/docs/{}", p.slug),
                                    prefetch_mode(cx),
                                ))
                            >
                                "← "
                                (&p.title)
                            </a>,
                            None => <span></span>,
                        }
                        if let Some(n) = next {
                            <a
                                (link_attrs(
                                    cx,
                                    format!("/docs/{}", n.slug),
                                    prefetch_mode(cx),
                                ))
                            >
                                (&n.title)
                                " →"
                            </a>
                        }
                    </nav>
                </article>
                <aside class="toc">
                    if !doc.toc.is_empty() {
                        <p class="eyebrow">"ON THIS PAGE"</p>
                        <nav aria-label="On this page">
                            for h in &doc.toc {
                                <a
                                    href=(format!("#{}", h.id))
                                    class=((h.level == 3).then_some("sub"))
                                >
                                    (&h.title)
                                </a>
                            }
                        </nav>
                    }
                </aside>
            </div>
        )
    })
}
