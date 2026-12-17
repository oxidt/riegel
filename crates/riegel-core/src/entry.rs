use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::UnknownFields;

/// How an entry's URL is compared with the page URL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// The entry's host and all of its subdomains.
    #[default]
    Domain,
    /// Only the entry's host (ignoring a leading `www.`).
    Exact,
    /// A mode from a newer build: matches nothing here, never broader than
    /// what was written. Kept and written back unchanged.
    #[serde(other)]
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    #[zeroize(skip)]
    pub id: Uuid,
    pub name: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub match_mode: MatchMode,
    /// `otpauth://` URI or base32 secret for one-time codes, see [`crate::Otp`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp: Option<String>,
    /// A passkey as stored ([`crate::passkey`]); one from a newer version is
    /// kept and written back unchanged but never used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<String>,
    /// Last change in unix milliseconds, set by the vault's mutators; sync
    /// keeps the newer version of an entry. 0 for entries from before sync.
    #[serde(default)]
    #[zeroize(skip)]
    pub updated_at: u64,
    /// Fields from a newer build, written back unchanged.
    #[serde(flatten)]
    pub unknown: UnknownFields,
}

/// Fields a user supplies when creating an entry.
#[derive(Clone, Debug, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EntryInput {
    pub name: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub match_mode: MatchMode,
    #[serde(default)]
    pub otp: Option<String>,
}

impl Entry {
    pub fn new(mut input: EntryInput) -> Self {
        // `EntryInput` zeroizes on drop, so fields are taken rather than moved.
        Self {
            id: Uuid::new_v4(),
            name: std::mem::take(&mut input.name),
            url: input.url.take(),
            username: std::mem::take(&mut input.username),
            password: std::mem::take(&mut input.password),
            notes: std::mem::take(&mut input.notes),
            match_mode: input.match_mode,
            otp: input.otp.take(),
            passkey: None,
            updated_at: 0,
            unknown: UnknownFields::default(),
        }
    }

    /// The passkey, if this build can use it.
    pub fn usable_passkey(&self) -> Option<crate::passkey::Passkey> {
        crate::passkey::Passkey::parse(self.passkey.as_deref()?)
    }

    /// The passkey's parts that are not secret, without decoding its key.
    pub fn passkey_public(&self) -> Option<crate::passkey::Public> {
        crate::passkey::Public::parse(self.passkey.as_deref()?)
    }

    /// The website's host (lowercase, without `www.`), if it has one.
    pub fn host(&self) -> Option<String> {
        Some(origin(self.url.as_deref()?)?.host)
    }

    /// True when the entry belongs to `page_url`: same host, or — in
    /// [`MatchMode::Domain`] — the page is on a subdomain of the entry's host
    /// (`accounts.example.com` matches an entry saved for `example.com`).
    ///
    /// Ports must match, and credentials saved for an `https` site are never
    /// offered on plain `http` (an `http` entry may still fill on `https`).
    pub fn matches_url(&self, page_url: &str) -> bool {
        self.match_rank(page_url).is_some()
    }

    /// `Some(0)` for a same-host match, `Some(1)` for a subdomain match.
    pub(crate) fn match_rank(&self, page_url: &str) -> Option<u8> {
        if self.match_mode == MatchMode::Unsupported {
            return None;
        }
        let entry = origin(self.url.as_deref()?)?;
        let page = origin(page_url)?;
        if entry.port != page.port || (entry.https && !page.https) {
            return None;
        }
        if page.host == entry.host {
            Some(0)
        } else if self.match_mode == MatchMode::Domain
            && page.host.ends_with(&format!(".{}", entry.host))
            // An entry saved for a public suffix (`github.io`, `co.uk`) would
            // otherwise match every unrelated site under it.
            && !psl::suffix(entry.host.as_bytes()).is_some_and(|s| s.is_known() && s.as_bytes() == entry.host.as_bytes())
        {
            Some(1)
        } else {
            None
        }
    }
}

struct Origin {
    https: bool,
    /// Lowercased, without a leading `www.`.
    host: String,
    /// Only an explicit, non-default port.
    port: Option<u16>,
}

/// Parses http(s) URLs; bare hosts like `example.com`, as users often type
/// them, are treated as `https`.
fn origin(raw: &str) -> Option<Origin> {
    let parsed = if raw.contains("://") {
        url::Url::parse(raw)
    } else {
        url::Url::parse(&format!("https://{raw}"))
    }
    .ok()?;
    let https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.strip_prefix("www.").map(str::to_owned).unwrap_or(host);
    Some(Origin {
        https,
        host,
        port: parsed.port(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(url: &str) -> Entry {
        let mut input = EntryInput::default();
        input.url = Some(url.into());
        Entry::new(input)
    }

    #[test]
    fn matches_same_host_and_subdomains() {
        let e = entry("https://example.com/login");
        assert!(e.matches_url("https://example.com/other"));
        assert!(e.matches_url("https://www.example.com"));
        assert!(e.matches_url("https://accounts.example.com"));
        assert!(entry("example.com").matches_url("https://example.com"));
    }

    #[test]
    fn exact_mode_ignores_subdomains() {
        let mut e = entry("https://app.example.com");
        e.match_mode = MatchMode::Exact;
        assert!(e.matches_url("https://app.example.com/login"));
        assert!(e.matches_url("https://www.app.example.com"));
        assert!(!e.matches_url("https://eu.app.example.com"));
        assert!(!e.matches_url("https://example.com"));
    }

    #[test]
    fn never_downgrades_https_and_requires_same_port() {
        let e = entry("https://example.com");
        assert!(!e.matches_url("http://example.com/login"));
        assert!(!e.matches_url("https://example.com:8443"));
        assert!(e.matches_url("https://example.com:443"));
        assert!(!entry("example.com").matches_url("http://example.com"));
        assert!(!e.matches_url("ftp://example.com"));

        let plain = entry("http://intranet.local:8080");
        assert!(plain.matches_url("http://intranet.local:8080/x"));
        assert!(plain.matches_url("https://intranet.local:8080"));
        assert!(!plain.matches_url("http://intranet.local"));
    }

    #[test]
    fn rejects_lookalike_hosts() {
        let e = entry("https://example.com");
        assert!(!e.matches_url("https://notexample.com"));
        assert!(!e.matches_url("https://example.com.evil.io"));
        assert!(!e.matches_url("not a url"));
    }

    #[test]
    fn a_public_suffix_matches_only_itself() {
        assert!(!entry("https://github.io").matches_url("https://alice.github.io"));
        assert!(!entry("https://co.uk").matches_url("https://example.co.uk"));
        assert!(entry("https://github.io").matches_url("https://github.io/x"));
        assert!(entry("https://alice.github.io").matches_url("https://www.alice.github.io"));
        // Not on the list, so subdomains still match.
        assert!(entry("http://nas").matches_url("http://media.nas"));
    }
}
