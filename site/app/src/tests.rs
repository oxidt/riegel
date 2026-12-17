//! Machine-readable routes. HTML pages need the asset bundle, which the test
//! binary does not have; `just smoke` checks them against a running server.

use crate::{config, content::Content};
use chrono::NaiveDate;
use topcoat::router::{Body, Router, RouterBuilderDiscoverExt, request::Request, to_bytes};

async fn get(path: &str) -> (u16, String, String) {
    let site = config::load(Some("https://example.test".into())).unwrap();
    let content = Content::load(NaiveDate::from_ymd_opt(2026, 11, 22).unwrap()).unwrap();
    let router = Router::builder()
        .discover()
        .with(site)
        .with(content)
        .build();
    let response = router
        .handle(Request::get(path).body(Body::empty()).unwrap())
        .await;
    let status = response.status().as_u16();
    let content_type = response.headers()["content-type"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        content_type,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

#[tokio::test]
async fn feeds_use_the_configured_origin_and_hide_unpublished_posts() {
    let (status, content_type, rss) = get("/rss.xml").await;
    assert_eq!(
        (status, content_type.as_str()),
        (200, "application/rss+xml; charset=utf-8")
    );
    assert!(rss.contains("<link>https://example.test/blog/iphone-approvals-preview</link>"));
    assert!(rss.contains("<pubDate>Sun, 22 Nov 2026 00:00:00 +0000</pubDate>"));

    let (_, _, sitemap) = get("/sitemap.xml").await;
    assert!(sitemap.contains("<loc>https://example.test/docs/getting-started</loc>"));
    assert!(sitemap.contains("<loc>https://example.test/docs/relay</loc>"));
    assert!(!sitemap.contains("/pricing"));
    for path in ["/legal-notice", "/privacy-policy"] {
        assert!(sitemap.contains(&format!("<loc>https://example.test{path}</loc>")));
    }

    let (_, _, robots) = get("/robots.txt").await;
    assert!(robots.contains("Sitemap: https://example.test/sitemap.xml"));
    assert!(robots.contains("Content-Signal: search=yes, ai-input=yes\n"));
    let (_, _, llms) = get("/llms.txt").await;
    assert!(llms.contains("(https://example.test/docs/agents)"));
    assert_eq!(get("/health").await.2, "ok");
}
