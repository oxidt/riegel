pub use app_core::config::Site;

pub fn load(origin: Option<String>) -> anyhow::Result<Site> {
    Site::parse(include_str!("../site.toml"), origin)
}
