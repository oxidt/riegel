use anyhow::{Context, Result, ensure};
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feature {
    pub title: String,
    pub description: String,
}
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub name: String,
    pub description: String,
    pub url: String,
    pub tagline: String,
    pub hero_title: String,
    pub hero_subtitle: String,
    pub hero_description: String,
    pub cta_label: String,
    pub cta_href: String,
    pub repo_href: String,
    pub enveil_href: String,
    pub footer_note: String,
    pub features: Vec<Feature>,
}
impl Site {
    pub fn parse(source: &str, origin: Option<String>) -> Result<Self> {
        let mut site: Self = toml::from_str(source)?;
        site.url = validate_origin(origin.as_deref().unwrap_or(&site.url))?;
        for href in [&site.cta_href, &site.repo_href, &site.enveil_href] {
            ensure!(safe_link(href), "Invalid link URL: {href}");
        }
        Ok(site)
    }
    pub fn absolute(&self, path: &str) -> String {
        format!("{}{path}", self.url)
    }
}
pub fn validate_origin(value: &str) -> Result<String> {
    let url = url::Url::parse(value).context("SITE_URL must be an absolute HTTP(S) origin")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "SITE_URL must be an HTTP(S) origin without credentials, a path, query or fragment"
    );
    Ok(url.origin().ascii_serialization())
}
pub fn safe_link(value: &str) -> bool {
    if value.trim() != value
        || value.chars().any(char::is_control)
        || value.contains('\\')
        || value.starts_with("//")
    {
        return false;
    }
    match url::Url::parse(value) {
        Ok(url) => {
            matches!(url.scheme(), "https" | "http" | "mailto")
                && url.username().is_empty()
                && url.password().is_none()
        }
        Err(url::ParseError::RelativeUrlWithoutBase) => !value.contains(':'),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_and_call_to_action_validation_reject_unsafe_urls() {
        for value in [
            "https://example.test/path",
            "https://user:secret@example.test",
            "//example.test",
            "javascript:alert(1)",
            "https://example.test?x=1",
            "https://example.test#x",
        ] {
            assert!(validate_origin(value).is_err());
        }
        assert_eq!(
            validate_origin("https://example.test/").unwrap(),
            "https://example.test"
        );
        for value in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "//elsewhere.test",
            "https:\\evil.test",
            " javaScript:alert(1)",
        ] {
            assert!(!safe_link(value));
        }
        for value in [
            "/docs",
            "#here",
            "https://example.test/checkout",
            "mailto:hello@example.test",
        ] {
            assert!(safe_link(value), "{value}");
        }
    }
}
