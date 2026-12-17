//! Sync settings. The transport lives in `riegel-platform`, the protocol in
//! [`crate::vault`] and [`crate::pairing`].

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// Where a vault syncs to. Stored inside the encrypted vault payload, never
/// uploaded.
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SyncConfig {
    /// S3 endpoint URL, e.g. `https://s3.eu-central-1.amazonaws.com`.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Prepended to the object key; may be empty.
    #[serde(default)]
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl SyncConfig {
    /// `<prefix><vault id>.json`
    pub fn object_key(&self, vault_id: Uuid) -> String {
        format!("{}{vault_id}.json", self.prefix)
    }

    /// Rejects prefixes whose object path would not be what `sync status`
    /// shows: `.`/`..` segments (normalised away in URLs), a leading `/`,
    /// `?`, `#`, `\` and control characters.
    ///
    /// The endpoint must be `https`, except on loopback hosts (`localhost`,
    /// `127.0.0.0/8`, `::1`), where plain `http` is allowed for local testing.
    pub fn validate(&self) -> Result<()> {
        let endpoint =
            url::Url::parse(&self.endpoint).map_err(|_| Error::SyncConfig("the endpoint is not a valid URL"))?;
        let loopback = match endpoint.host() {
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        };
        match endpoint.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => {
                return Err(Error::SyncConfig(
                    "the endpoint must use https (plain http only for localhost)",
                ));
            }
            _ => return Err(Error::SyncConfig("the endpoint must be an https URL")),
        }
        let p = &self.prefix;
        if p.starts_with('/') {
            return Err(Error::SyncConfig("the prefix must not start with `/`"));
        }
        if p.split('/').any(|s| s == "." || s == "..") {
            return Err(Error::SyncConfig(
                "the prefix must not contain `.` or `..` path segments",
            ));
        }
        if p.chars().any(|c| c.is_control() || matches!(c, '?' | '#' | '\\')) {
            return Err(Error::SyncConfig(
                "the prefix must not contain `?`, `#`, `\\` or control characters",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for SyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SyncConfig {
        SyncConfig {
            endpoint: "http://localhost:9000".into(),
            region: "us-east-1".into(),
            bucket: "riegel".into(),
            prefix: "p/".into(),
            access_key_id: "AKID".into(),
            secret_access_key: "s3cret-value".into(),
        }
    }

    #[test]
    fn prefixes_that_change_the_path_are_rejected() {
        for ok in ["", "riegel/", "a/b-c_d.e/", "..a/", "a../"] {
            let mut c = config();
            c.prefix = ok.into();
            assert!(c.validate().is_ok(), "{ok:?}");
        }
        for bad in [
            "/a/", ".", "./", "a/../", "../x/", "a/./b/", "a?b/", "a#b/", "a\\b/", "a\nb/",
        ] {
            let mut c = config();
            c.prefix = bad.into();
            assert!(matches!(c.validate(), Err(Error::SyncConfig(_))), "{bad:?}");
        }
    }

    #[test]
    fn endpoint_must_be_https_unless_loopback() {
        for ok in [
            "https://s3.eu-central-1.amazonaws.com",
            "http://localhost:9000",
            "http://LOCALHOST",
            "http://127.0.0.1:9000",
            "http://127.1.2.3",
            "http://[::1]:9000",
        ] {
            let mut c = config();
            c.endpoint = ok.into();
            assert!(c.validate().is_ok(), "{ok:?}");
        }
        for bad in [
            "http://s3.example.com",
            "http://192.168.1.10:9000",
            "http://localhost.example.com",
            "ftp://localhost",
            "s3.example.com",
            "",
        ] {
            let mut c = config();
            c.endpoint = bad.into();
            assert!(matches!(c.validate(), Err(Error::SyncConfig(_))), "{bad:?}");
        }
    }

    #[test]
    fn debug_hides_the_secret() {
        assert!(!format!("{:?}", config()).contains("s3cret"));
    }
}
