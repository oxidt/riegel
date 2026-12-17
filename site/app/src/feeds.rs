//! Machine-readable routes: RSS, sitemap, robots.txt, llms.txt and health.

use topcoat::{
    Result,
    context::Cx,
    router::{Body, response::Response, route},
};

use crate::app::{content, site};

fn text(content_type: &str, body: String) -> Result<Response> {
    Ok(Response::builder()
        .header("content-type", content_type)
        .body(Body::from(body))?)
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[route(GET "/health")]
async fn health(cx: &Cx) -> Result<&'static str> {
    Ok("ok")
}

#[route(GET "/robots.txt")]
async fn robots(cx: &Cx) -> Result<String> {
    Ok(format!(
        "User-agent: *\nContent-Signal: search=yes, ai-input=yes\nAllow: /\nSitemap: {}/sitemap.xml\n",
        site(cx).url
    ))
}

#[route(GET "/llms.txt")]
async fn llms(cx: &Cx) -> Result<String> {
    let site = site(cx);
    Ok(content(cx).llms_txt(&site.name, &site.description, &site.url))
}

#[route(GET "/rss.xml")]
async fn rss(cx: &Cx) -> Result<Response> {
    let site = site(cx);
    let mut feed = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\"><channel><title>{}</title><link>{}</link><description>{}</description><language>en</language><atom:link href=\"{}/rss.xml\" rel=\"self\" type=\"application/rss+xml\"/>",
        xml(&site.name),
        xml(&site.url),
        xml(&site.description),
        xml(&site.url)
    );
    for a in &content(cx).posts {
        let link = xml(&site.absolute(&format!("/blog/{}", a.slug)));
        let date = a
            .date
            .expect("published posts have a date")
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .to_rfc2822();
        feed.push_str(&format!(
            "<item><title>{}</title><link>{link}</link><guid isPermaLink=\"true\">{link}</guid><description>{}</description><pubDate>{date}</pubDate>",
            xml(&a.title),
            xml(&a.description)
        ));
        for tag in &a.tags {
            feed.push_str(&format!("<category>{}</category>", xml(tag)));
        }
        feed.push_str("</item>");
    }
    feed.push_str("</channel></rss>");
    text("application/rss+xml; charset=utf-8", feed)
}

#[route(GET "/sitemap.xml")]
async fn sitemap(cx: &Cx) -> Result<Response> {
    let (site, content) = (site(cx), content(cx));
    let mut map = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">",
    );
    for path in ["/", "/blog", "/legal-notice", "/privacy-policy"]
        .into_iter()
        .map(str::to_owned)
        .chain(content.docs.iter().map(|a| format!("/docs/{}", a.slug)))
        .chain(content.posts.iter().map(|a| format!("/blog/{}", a.slug)))
    {
        map.push_str(&format!(
            "<url><loc>{}</loc></url>",
            xml(&site.absolute(&path))
        ));
    }
    map.push_str("</urlset>");
    text("application/xml; charset=utf-8", map)
}
