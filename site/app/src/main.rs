mod app;
mod config;
mod content;
mod feeds;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    let site = config::load(std::env::var("SITE_URL").ok()).expect("Valid site configuration");
    // Publication is evaluated once at startup; restart on a scheduled date.
    let content = content::Content::load(chrono::Utc::now().date_naive())
        .expect("Valid docs and blog content");
    topcoat::start(app::router(site, content)).await.unwrap();
}

#[cfg(test)]
mod tests;
