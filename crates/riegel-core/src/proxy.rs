//! Operations understood by both the CLI and the signed broker. No credential,
//! response selector or caller-provided headers travel in a request.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{Error::AgentAccess, Result, valid_github_repository};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub enum BrokerRequest {
    Capabilities,
    Session {
        minutes: u8,
        operation: Box<BrokerRequest>,
    },
    /// Reuse only the exact request held by this XPC peer.
    Repeat,
    Github {
        repo: String,
        issue: u64,
    },
    Get {
        host: String,
        path: String,
    },
    Preset(Preset),
    /// Run one saved operation and return only a pass/fail result.
    Test {
        vault: Uuid,
        entry: Uuid,
        operation: Box<BrokerRequest>,
    },
}

impl BrokerRequest {
    pub fn valid(&self) -> bool {
        match self {
            Self::Capabilities | Self::Repeat => true,
            Self::Session { minutes, .. } if !matches!(minutes, 15 | 60) => false,
            Self::Github { repo, issue } => valid_github_repository(repo) && *issue > 0,
            Self::Get { host, path } => valid_target(host, path),
            Self::Preset(Preset::GithubRepo(repo)) => valid_github_repository(repo),
            Self::Preset(_) => true,
            Self::Test { operation, .. } | Self::Session { operation, .. } => {
                matches!(**operation, Self::Get { .. } | Self::Github { .. } | Self::Preset(_)) && operation.valid()
            }
        }
    }
}

/// Presets expand to the same exact GET grants as custom endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Preset {
    CloudflareVerify,
    CloudflareZones,
    GithubRepo(String),
}

impl Preset {
    pub fn target(&self) -> (&'static str, String, &'static str) {
        match self {
            Self::CloudflareVerify => (
                "api.cloudflare.com",
                "/client/v4/user/tokens/verify".into(),
                "success, result.status",
            ),
            Self::CloudflareZones => (
                "api.cloudflare.com",
                "/client/v4/zones".into(),
                "success, result[].name",
            ),
            Self::GithubRepo(repo) => (
                "api.github.com",
                format!("/repos/{repo}"),
                "full_name, private, default_branch",
            ),
        }
    }

    pub fn request(&self) -> BrokerRequest {
        let (host, path, _) = self.target();
        BrokerRequest::Get {
            host: host.into(),
            path,
        }
    }
}

// Only literal DNS names and unreserved path components. The HTTP resolver
// also checks the actual addresses it passes to the connector.
fn valid_target(host: &str, path: &str) -> bool {
    host.len() + path.len() <= 256
        && host.len() <= 150
        && host.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(tld, "local" | "localhost" | "internal" | "arpa" | "onion")
        })
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !label.starts_with("xn--")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && path.len() <= 180
        && (path == "/"
            || path.strip_prefix('/').is_some_and(|rest| {
                rest.split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
                })
            }))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpPolicy {
    pub host: String,
    pub path: String,
    pub fields: Vec<String>,
    // Never send a replacement password to a previously approved destination.
    token_digest: [u8; 32],
}

impl HttpPolicy {
    /// Recognize existing manual bindings only if they release exactly the preset fields.
    pub fn preset(&self) -> Option<Preset> {
        let preset = match self.host.as_str() {
            "api.cloudflare.com" if self.path == Preset::CloudflareVerify.target().1 => Preset::CloudflareVerify,
            "api.cloudflare.com" => Preset::CloudflareZones,
            "api.github.com" => {
                let repo = self.path.strip_prefix("/repos/")?;
                if !valid_github_repository(repo) {
                    return None;
                }
                Preset::GithubRepo(repo.into())
            }
            _ => return None,
        };
        let (_, path, fields) = preset.target();
        (self.path == path && self.fields.iter().map(String::as_str).eq(fields.split(", "))).then_some(preset)
    }

    pub(crate) fn new(host: &str, path: &str, fields: &str, token: &str) -> Result<Self> {
        if !valid_target(host, path) {
            return Err(AgentAccess(
                "Enter a lowercase public hostname and one exact path starting with /. Up to 256 characters combined. No queries or wildcards.",
            ));
        }
        let fields: Vec<_> = fields.split(',').map(|s| s.trim().to_owned()).collect();
        if fields.len() > 8
            || fields.iter().enumerate().any(|(i, field)| {
                fields[..i].contains(field)
                    || field.len() > 80
                    || field.matches("[]").count() > 1
                    || !field.split('.').all(|part| {
                        let key = part.strip_suffix("[]").unwrap_or(part);
                        !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    })
            })
        {
            return Err(AgentAccess(
                "Choose 1 to 8 distinct JSON fields, such as success, result[].name.",
            ));
        }
        let bare = token.trim_end_matches('=');
        if bare.is_empty()
            || token.len() > 4096
            || !bare
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return Err(AgentAccess(
                "Store a bearer token in Password without the Bearer prefix.",
            ));
        }
        Ok(Self {
            host: host.into(),
            path: path.into(),
            fields,
            token_digest: Sha256::digest(token.as_bytes()).into(),
        })
    }

    pub(crate) fn matches_token(&self, token: &str) -> bool {
        self.token_digest == <[u8; 32]>::from(Sha256::digest(token.as_bytes()))
    }

    /// Keep a flat object keyed by the exact selectors the user approved.
    /// A named object cannot silently become a grant for all its children.
    pub fn project(&self, json: &Value) -> Option<Value> {
        let mut output = serde_json::Map::new();
        for field in &self.fields {
            let value = match field.split_once("[]") {
                Some((prefix, suffix)) => {
                    let items = lookup(json, prefix)?.as_array()?;
                    let key = suffix.strip_prefix('.').unwrap_or(suffix);
                    Value::Array(items.iter().map(|item| scalar(item, key)).collect::<Option<_>>()?)
                }
                None => scalar(json, field)?,
            };
            output.insert(field.clone(), value);
        }
        Some(Value::Object(output))
    }
}

fn lookup<'a>(mut value: &'a Value, path: &str) -> Option<&'a Value> {
    if !path.is_empty() {
        for key in path.split('.') {
            value = value.get(key)?;
        }
    }
    Some(value)
}

fn scalar(value: &Value, path: &str) -> Option<Value> {
    let v = lookup(value, path)?;
    (!v.is_object() && !v.is_array()).then(|| v.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_public_targets_only() {
        for host in [
            "",
            "localhost",
            "a.local",
            "a.internal",
            "127.1",
            "127.0.0.1",
            "[::1]",
            "1.2.3.4.",
            "a..com",
            "example.com:443",
            "a@b.com",
            "https://api.com",
            "*.com",
            "api.COM",
            "b%2ecom",
            "xn--80ak6aa92e.com",
        ] {
            assert!(!valid_target(host, "/v1/list"), "{host}");
        }
        for path in [
            "",
            "zones",
            "//example.com",
            "/.",
            "/../x",
            "/x//y",
            "/x?token=1",
            "/x#f",
            "/%2e%2e",
            "/a\\b",
            "/x\ny",
            "/v1/*",
        ] {
            assert!(!valid_target("api.example.com", path), "{path}");
        }
        assert!(valid_target("api.example.com", "/v1/users/test_1.json"));
    }

    #[test]
    fn only_explicit_scalar_fields_leave_the_broker() {
        let policy = |fields| HttpPolicy::new("api.example.com", "/v1/items", fields, "fixture_token");
        for bad in [
            "",
            "*",
            "user.*",
            "items[][].name",
            "a,,b",
            "id,id",
            "a.b.",
            "items[1]",
            "a,b,c,d,e,f,g,h,i",
        ] {
            assert!(policy(bad).is_err(), "{bad}");
        }
        let json = json!({"user":{"id":7,"email":"private"},"items":[{"name":"a","secret":true},{"name":"b"}]});
        assert_eq!(
            policy("user.id, items[].name").unwrap().project(&json),
            Some(json!({"user.id":7,"items[].name":["a","b"]}))
        );
        for field in ["user", "items", "user.missing", "items[]", "items[].secret"] {
            assert!(policy(field).unwrap().project(&json).is_none());
        }
    }

    #[test]
    fn projection_preserves_null_and_empty_lists_but_rejects_partial_results() {
        let policy = HttpPolicy::new("api.example.com", "/", "id, items[].name", "fixture_token").unwrap();
        assert_eq!(
            policy.project(&json!({"id":null,"items":[]})),
            Some(json!({"id":null,"items[].name":[]}))
        );
        assert_eq!(
            policy.project(&json!({"id":1,"items":[{"name":"a"},{"name":null}]})),
            Some(json!({"id":1,"items[].name":["a",null]}))
        );
        for invalid in [json!({"name":{"secret":true}}), json!({"name":[]}), json!({})] {
            let response = json!({"id":1,"items":[{"name":"a"}, invalid]});
            assert!(policy.project(&response).is_none());
        }
    }
}
