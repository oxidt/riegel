//! Runs inside RiegelBroker.xpc. Only explicitly permitted fields leave this process.
use std::ffi::{CStr, c_char};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use riegel_core::{BrokerRequest, HttpPolicy, Preset, Vault, VaultFile};
use riegel_platform::approval::{self, Check};
use riegel_platform::{biometric, lock, store::VaultStore, vaults};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::http::HeaderValue;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use zeroize::Zeroizing;

// A peer can repeat one immutable read. Keep only the bound token and projection,
// never the vault key. A change to the encrypted file invalidates the grant.
struct Read {
    url: String,
    token: Zeroizing<String>,
    policy: Option<HttpPolicy>,
}

struct Grant {
    read: Read,
    active: vaults::VaultRef,
    revision: [u8; 32],
    generation: lock::Generation,
    expires: Instant,
    wall_expires: SystemTime,
    last_used: Instant,
}

fn revision(file: &VaultFile) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(file).expect("serializable vault file")).into()
}

impl Grant {
    fn valid(&self) -> bool {
        Instant::now() < self.expires
            && SystemTime::now() < self.wall_expires
            && self.last_used.elapsed() < lock::IDLE_LOCK
            && !self.generation.changed()
            && vaults::active().as_ref().ok() == Some(&self.active)
    }

    fn run(&mut self, client: &ureq::Agent) -> Result<String, i32> {
        let current = || {
            // Approval and blocking HTTPS can delay main-run-loop lock notifications.
            lock::mac::poll()
                && VaultFile::load(&self.active.path).is_ok_and(|f| revision(&f) == self.revision)
                && self.valid()
        };
        if !current() {
            return Err(125);
        }
        let output = fetch(&self.read, false, client)?;
        if !current() {
            return Err(125);
        }
        self.last_used = Instant::now();
        Ok(output)
    }
}

// SAFETY: main.m owns one nullable Box pointer per peer, used only on the main queue.
#[unsafe(no_mangle)]
unsafe extern "C" fn riegel_broker_expire(slot: &mut Option<Box<Grant>>, disconnect: bool) {
    if disconnect || slot.as_ref().is_some_and(|grant| !grant.valid()) {
        *slot = None;
    }
}

/// Called on the XPC service main thread. Home comes from getpwuid, never IPC.
/// SAFETY: main.m supplies valid NUL-terminated inputs and a writable buffer
/// of capacity bytes. The peer's nullable Box is taken before approval can
/// pump the run loop. No borrow of its storage survives a nested callback.
#[unsafe(no_mangle)]
unsafe extern "C" fn riegel_broker_request(
    slot: *mut Option<Box<Grant>>,
    home: *const c_char,
    operation: *const c_char,
    out: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: see the caller contract above.
    let mut grant = unsafe { (*slot).take() };
    let (Ok(home), Ok(message)) = (
        unsafe { CStr::from_ptr(home) }.to_str(),
        unsafe { CStr::from_ptr(operation) }.to_str(),
    ) else {
        return 125;
    };
    let Ok(operation) = serde_json::from_str::<BrokerRequest>(message) else {
        return 125;
    };
    let root = Path::new(home).join("Library/Application Support/riegel");
    vaults::set_config_dir(root.clone());
    let Ok(active) = vaults::active() else { return 125 };
    if !active.path.starts_with(&root) || active.path.canonicalize().as_ref().ok() != Some(&active.path) {
        return 125;
    }
    let store = VaultStore::at(active.path);
    if matches!(operation, BrokerRequest::Session { .. }) {
        static OBSERVE: std::sync::Once = std::sync::Once::new();
        OBSERVE.call_once(lock::mac::observe);
    }
    match execute(
        &mut grant,
        &operation,
        &active.name,
        &store,
        &[&approval::approve_keychain, &approval::approve_yubikey],
        &client(),
    ) {
        Ok(output) if output.len() < capacity => {
            // SAFETY: the checked buffer has room for output and its terminator.
            unsafe {
                out.copy_from_nonoverlapping(output.as_ptr(), output.len());
                out.add(output.len()).write(0);
                *slot = grant;
            }
            0
        }
        Ok(_) => 1,
        Err(code) => code,
    }
}

// Filter the addresses the connector actually uses. A separate DNS preflight
// would leave a second lookup between the check and the connection.
#[derive(Debug)]
struct PublicResolver;

impl Resolver for PublicResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addresses
            .iter()
            .all(|addr| addr.port() == 443 && public_address(addr.ip()))
        {
            Ok(addresses)
        } else {
            Err(ureq::Error::HostNotFound)
        }
    }
}

fn public_address(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && !matches!(
                    (a, b, c),
                    (0 | 224..=255, _, _) | (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
        }
        // Global unicast only. Exclude transition, special-purpose and documentation prefixes.
        IpAddr::V6(v) => {
            // RFC 6052 well-known NAT64 prefix. The embedded destination
            // must pass the same checks as a directly resolved IPv4 address.
            if let [0x64, 0xff9b, 0, 0, 0, 0, ..] = v.segments() {
                return public_address(IpAddr::V4(std::net::Ipv4Addr::from_bits(v.to_bits() as u32)));
            }
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && !matches!((a, b), (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff))
        }
    }
}

fn client() -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    ureq::Agent::with_parts(config, DefaultConnector::default(), PublicResolver)
}

fn execute(
    slot: &mut Option<Box<Grant>>,
    operation: &BrokerRequest,
    vault: &str,
    store: &VaultStore,
    checks: &[Check],
    client: &ureq::Agent,
) -> Result<String, i32> {
    let previous = slot.take();
    if !operation.valid() || vault.is_empty() || !biometric::shown_exactly(vault) {
        return Err(125);
    }
    if matches!(operation, BrokerRequest::Repeat) {
        let mut grant = previous.ok_or(125)?;
        let result = grant.run(client)?;
        *slot = Some(grant);
        return Ok(result);
    }
    drop(previous);
    let unlock = |reason: &str| {
        if reason.chars().count() > approval::MAX_REASON {
            return Err(125);
        }
        let key = approval::approve_first(checks, store.path(), reason).map_err(|(code, _)| code)?;
        let file = store.load().map_err(|_| 125)?;
        let unlocked = Vault::unlock_with_key(&file, key).map_err(|_| 125)?;
        Ok((unlocked, file))
    };
    let (operation, test, session) = match operation {
        BrokerRequest::Capabilities => {
            let reason = format!(
                "list configured proxy actions in vault {} without entry names or targets",
                biometric::quoted(vault)
            );
            let (unlocked, _) = unlock(&reason)?;
            return serde_json::to_string(&unlocked.capabilities()).map_err(|_| 1);
        }
        BrokerRequest::Test {
            vault,
            entry,
            operation,
        } => (operation.as_ref(), Some((*vault, *entry)), None),
        BrokerRequest::Session { minutes, operation } => {
            let generation = lock::Generation::current().map_err(|_| 125)?;
            (operation.as_ref(), None, Some((*minutes, generation)))
        }
        other => (other, None, None),
    };
    let expanded;
    let (operation, preset) = match operation {
        BrokerRequest::Preset(p) => {
            expanded = p.request();
            (&expanded, Some(p))
        }
        other => (other, None),
    };
    let (url, action) = match operation {
        BrokerRequest::Github { repo, issue } => (
            format!("https://api.github.com/repos/{repo}/issues/{issue}"),
            format!("read the title of GitHub issue {repo}#{issue} from api.github.com"),
        ),
        BrokerRequest::Get { host, path } => (
            format!("https://{host}{path}"),
            format!("read configured JSON fields via GET https://{host}{path}"),
        ),
        _ => return Err(125),
    };
    let action = if test.is_some() {
        format!("test access to {url} (status only)")
    } else {
        action
    };
    let action = match session {
        Some((minutes, _)) => format!("allow this connection {minutes} minutes to repeatedly {action}"),
        None => action,
    };
    let reason = format!("{action} using the proxy token in vault {}", biometric::quoted(vault));
    let name = vault;
    let (vault, file) = unlock(&reason)?;
    if let Some((expected, entry)) = test {
        let bound = match operation {
            BrokerRequest::Github { repo, .. } => vault.github_repository(entry) == Some(repo),
            BrokerRequest::Get { host, path } => vault.http_policies(entry).any(|p| p.host == *host && p.path == *path),
            _ => false,
        };
        if vault.vault_id() != expected || !bound {
            return Err(125);
        }
    }
    let (token, policy) = match operation {
        BrokerRequest::Github { repo, .. } => (vault.github_issues_token(repo).map_err(|_| 125)?, None),
        BrokerRequest::Get { host, path } => {
            let (policy, token) = vault.http_get_token(host, path).map_err(|_| 125)?;
            if preset.is_some() && policy.preset().as_ref() != preset {
                return Err(125);
            }
            (token, Some(policy.clone()))
        }
        _ => return Err(125),
    };
    let read = Read {
        url,
        token: Zeroizing::new(token.to_owned()),
        policy,
    };
    drop(vault);
    if let Some((minutes, generation)) = session {
        let lifetime = Duration::from_secs(u64::from(minutes) * 60);
        let mut grant = Box::new(Grant {
            read,
            active: vaults::VaultRef {
                name: name.into(),
                path: store.path().into(),
            },
            revision: revision(&file),
            generation,
            expires: Instant::now() + lifetime,
            wall_expires: SystemTime::now() + lifetime,
            last_used: Instant::now(),
        });
        let result = grant.run(client)?;
        *slot = Some(grant);
        Ok(result)
    } else {
        fetch(&read, test.is_some(), client)
    }
}

fn fetch(read: &Read, test: bool, client: &ureq::Agent) -> Result<String, i32> {
    let Read { url, token, policy } = read;
    let auth = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let mut header = HeaderValue::from_str(&auth).map_err(|_| 125)?;
    header.set_sensitive(true);
    let request = client
        .get(url.as_str())
        .header("User-Agent", "Riegel")
        .header("Authorization", header);
    let request = if policy.is_some() {
        request.header("Accept", "application/json")
    } else {
        request
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2026-03-10")
    };
    let mut response = request.call().map_err(|_| 1)?;
    if response.status() != 200 {
        return Err(1);
    }
    let bytes = Zeroizing::new(
        response
            .body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_vec()
            .map_err(|_| 1)?,
    );
    let output = if let Some(policy) = policy {
        let json = serde_json::from_slice(&bytes).map_err(|_| 1)?;
        let projected = policy.project(&json).ok_or(1)?;
        if test {
            match policy.preset() {
                Some(Preset::CloudflareVerify)
                    if projected["success"] != true || projected["result.status"] != "active" =>
                {
                    return Err(1);
                }
                Some(Preset::CloudflareZones) if projected["success"] != true => return Err(1),
                _ => {}
            }
        }
        serde_json::to_string(&projected).map_err(|_| 1)?
    } else {
        #[derive(Deserialize)]
        struct Reply {
            title: String,
        }
        serde_json::from_slice::<Reply>(&bytes).map_err(|_| 1)?.title
    };
    if output.is_empty()
        || output.len() >= 65536
        || output.contains(token.as_str())
        || output.chars().any(char::is_control)
    {
        return Err(1);
    }
    Ok(if test { "ok".to_owned() } else { output })
}

#[cfg(test)]
mod tests {
    use super::*;
    use riegel_core::{AgentAccess, EntryInput};
    use std::cell::Cell;
    use ureq::http::{Request, Response};
    use ureq::middleware::MiddlewareNext;
    use ureq::{Body, SendBody};

    fn execute(
        operation: &BrokerRequest,
        vault: &str,
        store: &VaultStore,
        checks: &[Check],
        client: &ureq::Agent,
    ) -> Result<String, i32> {
        super::execute(&mut None, operation, vault, store, checks, client)
    }

    fn github(repo: &str, issue: u64) -> BrokerRequest {
        BrokerRequest::Github {
            repo: repo.into(),
            issue,
        }
    }

    #[test]
    fn refuses_special_addresses_and_malformed_wire_requests() {
        for addr in [
            "0.0.0.0",
            "10.1.1.2",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.2",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::101:101",
            "2002:7f00:1::1",
            "2001:db8::1",
        ] {
            assert!(!public_address(addr.parse().unwrap()), "{addr}");
        }
        for addr in ["1.1.1.1", "2606:4700:4700::1111", "64:ff9b::101:101"] {
            assert!(public_address(addr.parse().unwrap()));
        }
        for message in [
            r#"{"Get":{"host":"api.example.com","path":"/","headers":{}}}"#,
            r#"{"Get":{"host":"api.example.com","path":"/","fields":["secret"]}}"#,
            r#"{"Post":{"host":"api.example.com","path":"/"}}"#,
        ] {
            assert!(serde_json::from_str::<BrokerRequest>(message).is_err());
        }
    }

    #[test]
    fn temporary_approval_is_local_to_one_peer_and_one_exact_read() {
        let _dir = crate::tests::fresh();
        let store = VaultStore::at(vaults::active().unwrap().path);
        let mut v = store.create("pw").unwrap();
        let id = store
            .modify(&mut v, |v| {
                let mut fields = EntryInput::default();
                fields.password = "github_pat_fixture".into();
                let id = v.add(fields).id;
                v.set_agent_access(id, AgentAccess::ProxyOnly)?;
                v.bind_github_issues(id, "acme/shop")?;
                Ok(id)
            })
            .unwrap();
        let key = v.key().clone();
        let approvals = Cell::new(0);
        let approve: Check = &|_, reason| {
            assert!(reason.contains("repeatedly read") && reason.contains("15 minutes"));
            assert!(reason.contains("acme/shop#42"));
            approvals.set(approvals.get() + 1);
            Ok(key.clone())
        };
        let http: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|req: Request<SendBody>, _: MiddlewareNext| {
                assert_eq!(req.uri(), "https://api.github.com/repos/acme/shop/issues/42");
                assert_eq!(req.headers()["authorization"], "Bearer github_pat_fixture");
                Ok(Response::new(
                    Body::builder().data(r#"{"title":"Updated","body":"private"}"#),
                ))
            })
            .build()
            .into();
        let never: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| panic!("unapproved network request"))
            .build()
            .into();
        let start = BrokerRequest::Session {
            minutes: 15,
            operation: Box::new(github("acme/shop", 42)),
        };
        let open = || {
            let mut peer = None;
            assert_eq!(
                super::execute(&mut peer, &start, "Personal", &store, &[approve], &http),
                Ok("Updated".into())
            );
            peer
        };
        let repeat = |slot: &mut Option<Box<Grant>>, client: &ureq::Agent| {
            super::execute(slot, &BrokerRequest::Repeat, "Personal", &store, &[], client)
        };
        let mut peer = open();
        assert_eq!(repeat(&mut None, &never), Err(125));
        assert_eq!(repeat(&mut peer, &http), Ok("Updated".into()));
        assert_eq!(approvals.get(), 1);
        assert_eq!(
            super::execute(&mut peer, &github("acme/shop", 43), "Personal", &store, &[], &never),
            Err(125)
        );
        assert!(peer.is_none());
        let mut peer = open();
        let lock_during_read: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| {
                lock::broadcast().unwrap();
                Ok(Response::new(Body::builder().data(r#"{"title":"Withheld"}"#)))
            })
            .build()
            .into();
        assert_eq!(repeat(&mut peer, &lock_during_read), Err(125));
        assert!(peer.is_none());
        let mut peer = open();
        let unavailable: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| Err(ureq::Error::HostNotFound))
            .build()
            .into();
        assert_eq!(repeat(&mut peer, &unavailable), Err(1));
        assert_eq!(repeat(&mut peer, &never), Err(125));
        for case in ["expired", "idle", "wall", "lock", "disconnect", "switch", "changed"] {
            let mut peer = open();
            let grant = peer.as_mut().unwrap();
            match case {
                "expired" => grant.expires = Instant::now(),
                "idle" => grant.last_used -= lock::IDLE_LOCK,
                "wall" => grant.wall_expires = SystemTime::now(),
                "lock" => lock::broadcast().unwrap(),
                // SAFETY: this test owns the only reference to the peer's slot.
                "disconnect" => unsafe { riegel_broker_expire(&mut peer, true) },
                "switch" => grant.active.name = "Other".into(),
                _ => store.modify(&mut v, |v| Ok(v.clear_proxy_binding(id)?)).unwrap(),
            }
            assert_eq!(repeat(&mut peer, &never), Err(125), "{case}");
            assert!(peer.is_none());
        }
        assert_eq!(
            super::execute(&mut None, &start, "Personal", &store, &[approve], &never),
            Err(125)
        );
    }

    #[test]
    fn connection_tests_are_approved_scoped_and_return_only_status() {
        use uuid::Uuid;
        let tmp = tempfile::tempdir().unwrap();
        let store = VaultStore::at(tmp.path().join("vault.json"));
        let mut v = store.create("pw").unwrap();
        let mut fields = EntryInput::default();
        fields.password = "fixture_bearer".into();
        let id = store
            .modify(&mut v, |v| {
                let id = v.add(fields).id;
                v.set_agent_access(id, AgentAccess::ProxyOnly)?;
                v.bind_preset(id, &Preset::CloudflareVerify)?;
                v.bind_http_get(id, "api.cloudflare.com", "/client/v4/zones", "result[].id")?;
                Ok(id)
            })
            .unwrap();
        let vault = v.vault_id();
        let key = v.key().clone();
        let test = |vault, entry, operation| BrokerRequest::Test {
            vault,
            entry,
            operation: Box::new(operation),
        };
        let verify = || Preset::CloudflareVerify.request();
        let op = test(vault, id, verify());
        let never: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| panic!("unapproved network request"))
            .build()
            .into();
        let approve: Check = &|_, _| Ok(key.clone());
        let discover = BrokerRequest::Capabilities;
        let cancel_discovery: Check = &|_, reason| {
            assert!(reason.contains("list configured proxy actions"));
            Err(biometric::Cancelled("cancel".into()).into())
        };
        assert_eq!(
            execute(&discover, "Work", &store, &[cancel_discovery], &never),
            Err(126)
        );
        assert_eq!(
            execute(&discover, "Work", &store, &[approve], &never).unwrap(),
            r#"["riegel request HOST GET /exact/path","riegel request cloudflare verify"]"#
        );
        for bad in [
            test(vault, Uuid::new_v4(), verify()),
            test(Uuid::new_v4(), id, verify()),
            test(vault, id, op.clone()),
            test(vault, id, BrokerRequest::Capabilities),
            test(vault, id, BrokerRequest::Repeat),
            BrokerRequest::Preset(Preset::CloudflareZones),
            BrokerRequest::Preset(Preset::GithubRepo("acme/../other".into())),
        ] {
            assert_eq!(execute(&bad, "Work", &store, &[approve], &never), Err(125));
        }
        let cancel: Check = &|_, reason| {
            assert!(reason.contains("test access to https://api.cloudflare.com/client/v4/user/tokens/verify"));
            Err(biometric::Cancelled("cancel".into()).into())
        };
        assert_eq!(execute(&op, "Work", &store, &[cancel], &never), Err(126));
        let response = |status: &'static str| -> ureq::Agent {
            ureq::Agent::config_builder()
                .middleware(move |req: Request<SendBody>, _: MiddlewareNext| {
                    assert_eq!(req.uri(), "https://api.cloudflare.com/client/v4/user/tokens/verify");
                    assert_eq!(req.headers()["authorization"], "Bearer fixture_bearer");
                    let body =
                        serde_json::json!({"success":true,"result":{"status":status,"id":"private"}}).to_string();
                    Ok(Response::new(Body::builder().data(body)))
                })
                .build()
                .into()
        };
        assert_eq!(
            execute(&op, "Work", &store, &[approve], &response("active")),
            Ok("ok".into())
        );
        assert_eq!(execute(&op, "Work", &store, &[approve], &response("expired")), Err(1));
        let named = BrokerRequest::Preset(Preset::CloudflareVerify);
        let output = execute(&named, "Work", &store, &[approve], &response("active")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&output).unwrap(),
            serde_json::json!({"success":true, "result.status":"active"})
        );
        store
            .modify(&mut v, |v| {
                v.remove_http_get(id, "/client/v4/user/tokens/verify");
                Ok(())
            })
            .unwrap();
        assert_eq!(execute(&op, "Work", &store, &[approve], &never), Err(125));
    }

    #[test]
    fn get_uses_the_bound_token_and_returns_only_allowed_values() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VaultStore::at(tmp.path().join("vault.json"));
        let mut v = store.create("pw").unwrap();
        let mut fields = EntryInput::default();
        fields.password = "github_pat_fixture".into();
        let id = store
            .modify(&mut v, |v| {
                let id = v.add(fields).id;
                v.set_agent_access(id, AgentAccess::ProxyOnly)?;
                v.bind_http_get(id, "api.example.com", "/zones", "success, result[].name")?;
                Ok(id)
            })
            .unwrap();
        let key = v.key().clone();
        let get = |host: &str, path: &str| BrokerRequest::Get {
            host: host.into(),
            path: path.into(),
        };
        let op = get("api.example.com", "/zones");
        let never: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| panic!("unapproved network request"))
            .build()
            .into();
        let approve: Check = &|_, reason| {
            assert!(!reason.contains("github_pat_fixture"));
            Ok(key.clone())
        };
        for (bad, vault) in [
            (get("api.example.com", "/zones?x"), "Work"),
            (get("127.0.0.1", "/zones"), "Work"),
            (get("api.example.com", "/zones"), "bad\nname"),
        ] {
            assert_eq!(
                execute(
                    &bad,
                    vault,
                    &store,
                    &[&|_, _| panic!("prompted for invalid request")],
                    &never
                ),
                Err(125)
            );
        }
        for other in [get("api.example.com", "/users"), get("other.example.com", "/zones")] {
            assert_eq!(execute(&other, "Work", &store, &[approve], &never), Err(125));
        }
        let cancel: Check = &|_, reason| {
            assert!(reason.contains("GET https://api.example.com/zones"));
            Err(biometric::Cancelled("cancel".into()).into())
        };
        assert_eq!(execute(&op, "Work", &store, &[cancel, approve], &never), Err(126));
        for (status, body, ok) in [
            (
                200,
                r#"{"success":true,"result":[{"name":"shop","secret":"github_pat_fixture"}]}"#,
                true,
            ),
            (302, "redirect", false),
            (400, "github_pat_fixture", false),
            (
                200,
                r#"{"success":true,"result":[{"name":"github_pat_fixture"}]}"#,
                false,
            ),
            (
                200,
                r#"{"success":true,"result":[{"name":{"secret":"private"}}]}"#,
                false,
            ),
            (200, "not json", false),
        ] {
            let http = ureq::Agent::config_builder()
                .middleware(move |req: Request<SendBody>, _: MiddlewareNext| {
                    assert_eq!(req.method(), "GET");
                    assert_eq!(req.uri(), "https://api.example.com/zones");
                    assert_eq!(req.headers()["authorization"], "Bearer github_pat_fixture");
                    assert!(req.headers()["authorization"].is_sensitive());
                    assert_eq!(req.headers()["accept"], "application/json");
                    assert!(!req.headers().contains_key("X-GitHub-Api-Version"));
                    Ok(Response::builder()
                        .status(status)
                        .body(Body::builder().data(body))
                        .unwrap())
                })
                .build()
                .into();
            let result = execute(&op, "Work", &store, &[approve], &http);
            if ok {
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&result.unwrap()).unwrap(),
                    serde_json::json!({"success":true, "result[].name":["shop"]})
                );
            } else {
                assert_eq!(result, Err(1));
            }
        }
        for mode in [AgentAccess::Off, AgentAccess::Environment, AgentAccess::ProxyOnly] {
            store.modify(&mut v, |v| Ok(v.set_agent_access(id, mode)?)).unwrap();
            assert_eq!(execute(&op, "Work", &store, &[approve], &never), Err(125));
        }
        store
            .modify(&mut v, |v| {
                v.bind_http_get(id, "api.example.com", "/zones", "success")?;
                Ok(v.bind_github_issues(id, "acme/shop")?)
            })
            .unwrap();
        assert_eq!(execute(&op, "Work", &store, &[approve], &never), Err(125));
    }

    #[test]
    fn get_limits_the_body_and_projected_output_independently() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VaultStore::at(tmp.path().join("vault.json"));
        let mut v = store.create("pw").unwrap();
        store
            .modify(&mut v, |v| {
                let mut fields = EntryInput::default();
                fields.password = "fixture_bearer".into();
                let id = v.add(fields).id;
                v.set_agent_access(id, AgentAccess::ProxyOnly)?;
                Ok(v.bind_http_get(id, "api.example.com", "/", "name")?)
            })
            .unwrap();
        let op = BrokerRequest::Get {
            host: "api.example.com".into(),
            path: "/".into(),
        };
        let approve: Check = &|_, _| Ok(v.key().clone());
        let request = |body: String| {
            let http = ureq::Agent::config_builder()
                .middleware(move |_: Request<SendBody>, _: MiddlewareNext| {
                    Ok(Response::new(Body::builder().data(body.clone())))
                })
                .build()
                .into();
            execute(&op, "Work", &store, &[approve], &http).map(|output| output.len())
        };
        let small = r#"{"name":"a"}"#;
        let padded = small.to_owned() + &" ".repeat(1024 * 1024 - small.len());
        assert_eq!(request(padded.clone()), Ok(small.len()));
        assert_eq!(request(padded + " "), Err(1));

        let projected = |size| format!(r#"{{"name":"{}"}}"#, "a".repeat(size - r#"{"name":""}"#.len()));
        assert_eq!(request(projected(65535)), Ok(65535));
        assert_eq!(request(projected(65536)), Err(1));
    }

    #[test]
    fn approval_and_binding_are_required_before_one_get_and_only_title_returns() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VaultStore::at(tmp.path().join("vault.json"));
        let mut vault = store.create("pw").unwrap();
        let mut fields = EntryInput::default();
        fields.password = "github_pat_fixture".into();
        let id = store.modify(&mut vault, |v| Ok(v.add(fields).id)).unwrap();
        let key = vault.key().clone();
        let approvals = Cell::new(0);
        let approve: Check = &|path, reason| {
            assert_eq!(path, store.path());
            assert!(reason.contains("title of GitHub issue acme/shop#42 from api.github.com"));
            assert!(!reason.contains("github_pat_fixture"));
            approvals.set(approvals.get() + 1);
            Ok(key.clone())
        };
        let http = client();
        assert!(http.config().https_only());
        assert!(http.config().proxy().is_none());
        assert_eq!(http.config().max_redirects(), 0);
        let never: ureq::Agent = ureq::Agent::config_builder()
            .middleware(|_: Request<SendBody>, _: MiddlewareNext| panic!("unapproved network request"))
            .build()
            .into();
        for (repo, number, name) in [
            ("../shop", 42, "Work"),
            ("acme/shop", 0, "Work"),
            ("acme/shop", 42, "bad\nname"),
        ] {
            assert_eq!(
                execute(&github(repo, number), name, &store, &[approve], &never),
                Err(125)
            );
        }
        assert_eq!(approvals.get(), 0);
        for mode in [AgentAccess::Off, AgentAccess::Environment, AgentAccess::ProxyOnly] {
            store.modify(&mut vault, |v| Ok(v.set_agent_access(id, mode)?)).unwrap();
            assert_eq!(
                execute(&github("acme/shop", 42), "Work", &store, &[approve], &never).unwrap_err(),
                125
            );
        }
        store
            .modify(&mut vault, |v| Ok(v.bind_github_issues(id, "acme/other")?))
            .unwrap();
        assert_eq!(
            execute(&github("acme/shop", 42), "Work", &store, &[approve], &never).unwrap_err(),
            125
        );
        store
            .modify(&mut vault, |v| Ok(v.bind_github_issues(id, "Acme/Shop")?))
            .unwrap();
        let cancel: Check = &|_, _| Err(biometric::Cancelled("cancel".into()).into());
        assert_eq!(
            execute(&github("acme/shop", 42), "Work", &store, &[cancel, approve], &never).unwrap_err(),
            126
        );
        assert_eq!(approvals.get(), 4);
        for (status, body) in [
            (200, r#"{"title":"Build succeeds","body":"github_pat_fixture"}"#),
            (302, r#"{"title":"redirect"}"#),
            (403, "github_pat_fixture"),
            (200, r#"{"title":"github_pat_fixture"}"#),
            (200, r#"{"title":"injected\nsecond line"}"#),
            (200, r#"{"message":"github_pat_fixture"}"#),
        ] {
            let http = ureq::Agent::config_builder()
                .middleware(move |req: Request<SendBody>, _: MiddlewareNext| {
                    assert_eq!(req.method(), "GET");
                    assert_eq!(req.uri(), "https://api.github.com/repos/acme/shop/issues/42");
                    assert_eq!(req.headers()["authorization"], "Bearer github_pat_fixture");
                    assert!(req.headers()["authorization"].is_sensitive());
                    Ok(Response::builder()
                        .status(status)
                        .body(Body::builder().data(body))
                        .unwrap())
                })
                .build()
                .into();
            let result = execute(&github("acme/shop", 42), "Work", &store, &[approve], &http);
            if body.contains("Build succeeds") {
                assert_eq!(result.unwrap(), "Build succeeds");
            } else {
                assert_eq!(result, Err(1));
            }
        }
        assert_eq!(approvals.get(), 10);
    }
}
