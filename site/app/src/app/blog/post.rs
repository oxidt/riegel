use topcoat::{
    Result,
    context::Cx,
    router::{error::RouterErrorExt, href, module_param, page},
    runtime::{link_attrs, prefetch_mode},
    view::{Unescaped, View, view},
};

use crate::app::{Meta, Section, content, shell};

// Turns this module's URL segment into the post slug: /blog/{slug}.
module_param!(pub slug);

#[page]
pub async fn page(cx: &Cx) -> Result<impl View> {
    let post = content(cx).post(slug(cx)).ok_or_not_found()?;
    let date = post.date.expect("published posts have a date");
    let meta = Meta::new(
        &post.title,
        &post.description,
        format!("/blog/{}", post.slug),
    )
    .section(Section::Blog)
    .article(post);
    Ok(view! {
        shell(
            meta: meta,
            <article class="post-article wrap">
                <a
                    class="text-link"
                    (link_attrs(cx, href!(super::page), prefetch_mode(cx)))
                >
                    "← Changelog"
                </a>
                <header class="article-heading">
                    <h1>(&post.title)</h1>
                    <p class="article-description">(&post.description)</p>
                </header>
                <div class="byline">
                    <time datetime=(date.to_string())>
                        (date.format("%B %d, %Y").to_string())
                    </time>
                    if let Some(author) = &post.author {
                        <span>(author)</span>
                    }
                    <span>
                        (post.minutes)
                        " min read"
                    </span>
                    for tag in &post.tags {
                        <span>
                            "#"
                            (tag)
                        </span>
                    }
                </div>
                // Rendered from repository Markdown, which only authors can change.
                <div class="prose">(Unescaped::new_unchecked(post.html.clone()))</div>
            </article>
        )
    })
}
