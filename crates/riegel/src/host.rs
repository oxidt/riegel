//! Native messaging host. The browser starts this process and talks to it over
//! stdio: each message is a u32 (native endian) length followed by JSON.
//!
//! Only the vault key is kept in memory; the vault file is re-read per
//! request so CLI edits show up immediately. Locks `IDLE_LOCK` after the last
//! unlock or credential release — passive requests (status, lookups) don't
//! extend it — and exits when the browser closes the port. After each unlock
//! it syncs once in the background if sync is set up.
//!
//! For passkeys the host is the WebAuthn client: it checks the page's origin
//! (which the extension takes from the browser, never from the page) against
//! the rp id and builds clientDataJSON from it. Signing in or creating a
//! passkey asks for a fresh biometric check for that request; only then is
//! the user verified (UV).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use riegel_core::passkey::{self, ClientDataKind, Passkey};
use riegel_core::{Vault, VaultKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use riegel_platform::lock::{self, Generation, IDLE_LOCK};
use riegel_platform::paths;
use riegel_platform::store::VaultStore;
use riegel_platform::sync;
use riegel_platform::{biometric, yubikey};

const MAX_INCOMING: u32 = 64 * 1024;

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Request {
    Status,
    Unlock {
        password: String,
    },
    UnlockBiometric,
    UnlockYubikey,
    Lock,
    Match {
        url: String,
    },
    LoginList {
        origin: String,
    },
    Generate,
    SaveLogin {
        origin: String,
        revision: String,
        entry: Option<Uuid>,
        username: String,
        password: String,
    },
    /// `url` is the page the credentials are for; the entry must match it.
    Credentials {
        entry: Uuid,
        url: String,
    },
    /// Current one-time code; same site check as `Credentials`.
    Otp {
        entry: Uuid,
        url: String,
    },
    /// Entries with a passkey of `rp_id` (only the credential ids in `allow`,
    /// base64url, when given). `origin` is the page's, from the browser.
    PasskeyMatch {
        origin: String,
        rp_id: String,
        #[serde(default)]
        allow: Vec<String>,
    },
    /// Signs in with the passkey of `entry`.
    PasskeyGet {
        origin: String,
        rp_id: String,
        challenge: String,
        entry: Uuid,
        user_verification: Verification,
    },
    /// Creates a passkey (ES256) on the matching entry or a new one.
    PasskeyCreate {
        origin: String,
        rp_id: String,
        user_id: String,
        user_name: String,
        user_display_name: String,
        challenge: String,
        algorithms: Vec<i64>,
        #[serde(default)]
        exclude: Vec<String>,
        user_verification: Verification,
    },
}

/// The page's `userVerification`.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Verification {
    Required,
    Preferred,
    Discouraged,
}

/// A refusal the extension tells apart by its `code`; the message is for people.
#[derive(Debug)]
struct Refusal {
    code: &'static str,
    message: &'static str,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for Refusal {}

const NO_BIOMETRICS: Refusal = Refusal {
    code: "uv_unavailable",
    message: "this site requires user verification, and Touch ID / Windows Hello is not set up for this vault",
};

/// [`NO_BIOMETRICS`] when it is set up but no sensor can be used right now
/// (e.g. the lid is closed); the browser takes over the same way.
const NO_SENSOR: Refusal = Refusal {
    code: "uv_unavailable",
    message: "this site requires user verification, and Touch ID / Windows Hello is not available right now",
};

struct Session {
    key: VaultKey,
    /// The vault file this key was unlocked for. Two files can share a key
    /// (one vault joined twice), so the key alone doesn't identify it.
    path: PathBuf,
    expires: Instant,
}

impl Session {
    fn new(store: &VaultStore, key: VaultKey) -> Self {
        Self {
            key,
            path: store.path().to_owned(),
            expires: Instant::now() + IDLE_LOCK,
        }
    }
}

enum Response {
    Value(Value),
    Credentials {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
}

#[derive(Serialize)]
struct Reply<'a, T: Serialize> {
    id: &'a Value,
    ok: bool,
    result: T,
}

#[derive(Deserialize)]
struct Envelope {
    id: Value,
    #[serde(flatten)]
    request: Request,
}

pub fn run() -> Result<()> {
    #[cfg(debug_assertions)]
    let trusted = std::env::var_os("RIEGEL_ALLOW_ANY_CALLER").is_some() || crate::caller::verify_parent().is_ok();
    #[cfg(not(debug_assertions))]
    let trusted = crate::caller::verify_parent().is_ok();
    if !trusted {
        // Browsers log host stderr; the extension sees the port disconnect.
        eprintln!(
            "riegel: refusing native messaging: {:#}",
            crate::caller::verify_parent().unwrap_err()
        );
        std::process::exit(1);
    }

    #[cfg(target_os = "macos")]
    lock::mac::observe();
    let mut generation = Generation::current()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(Some(msg)) = read_message(&mut stdin) {
            if tx.send(msg).is_err() {
                break;
            }
        }
    });

    let mut session: Option<Session> = None;
    let mut stdout = io::stdout().lock();
    loop {
        let wait = session
            .as_ref()
            .map_or(IDLE_LOCK, |s| s.expires.saturating_duration_since(Instant::now()));
        let received = rx.recv_timeout(wait.min(lock::POLL));
        #[cfg(target_os = "macos")]
        lock::mac::poll();
        let now = Generation::current()?;
        if session
            .as_ref()
            .is_some_and(|s| now != generation || Instant::now() >= s.expires)
        {
            session = None;
            write_message(&mut stdout, br#"{"event":"locked"}"#)?;
        }
        generation = now;
        let raw = match received {
            Ok(raw) => raw,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
        };
        let bytes = match serde_json::from_slice::<Envelope>(&raw) {
            Ok(env) => match handle_current(env.request, &mut session, generation) {
                Ok(Response::Value(result)) => serde_json::to_vec(&Reply {
                    id: &env.id,
                    ok: true,
                    result,
                })?,
                Ok(Response::Credentials { username, password }) => serde_json::to_vec(&Reply {
                    id: &env.id,
                    ok: true,
                    result: Creds {
                        username: &username,
                        password: &password,
                    },
                })?,
                Err(e) => {
                    let mut reply = json!({ "id": env.id, "ok": false, "error": format!("{e:#}") });
                    if let Some(r) = e.chain().find_map(|c| c.downcast_ref::<Refusal>()) {
                        reply["code"] = json!(r.code);
                    }
                    serde_json::to_vec(&reply)?
                }
            },
            Err(e) => serde_json::to_vec(&json!({ "id": null, "ok": false, "error": format!("bad request: {e}") }))?,
        };
        write_message(&mut stdout, &Zeroizing::new(bytes))?;
    }
}

#[derive(Serialize)]
struct Creds<'a> {
    username: &'a str,
    password: &'a str,
}

// A prompt may have been open during a lock. Discard its result too.
fn handle_current(req: Request, session: &mut Option<Session>, generation: Generation) -> Result<Response> {
    let result = handle(req, session);
    #[cfg(target_os = "macos")]
    lock::mac::poll();
    if session.is_some() && generation.changed() {
        *session = None;
        bail!("Riegel locked during the request");
    }
    result
}

fn handle(req: Request, session: &mut Option<Session>) -> Result<Response> {
    Ok(Response::Value(match req {
        Request::Status => json!({
            "vault_exists": VaultStore::open()?.exists(),
            "vault": riegel_platform::vaults::active().map(|v| v.name).unwrap_or_default(),
            // Checked against the vault file: switching the active vault
            // (or rotating its key) ends a session made for the old one.
            "unlocked": session.is_some() && open(session).is_ok(),
            // Only for a vault that has a Touch ID key, so the menu does
            // not offer a button that can only answer "not enabled".
            "biometric": biometric::name().filter(|_| paths::vault().is_ok_and(|p| enrolled(&p))),
            "yubikey": yubikey::available(&paths::vault()?),
        }),
        Request::Unlock { password } => {
            let password = Zeroizing::new(password);
            let store = VaultStore::open()?;
            let vault = store.unlock_password(&password)?;
            *session = Some(Session::new(&store, vault.key().clone()));
            sync_in_background(store, &vault);
            json!({})
        }
        Request::UnlockBiometric => {
            let store = VaultStore::open()?;
            let vault =
                store.unlock_biometric(&format!("{} for the browser", biometric::unlock_reason(store.path())))?;
            *session = Some(Session::new(&store, vault.key().clone()));
            sync_in_background(store, &vault);
            json!({})
        }
        Request::UnlockYubikey => {
            let store = VaultStore::open()?;
            let vault = store.unlock_yubikey()?;
            *session = Some(Session::new(&store, vault.key().clone()));
            sync_in_background(store, &vault);
            json!({})
        }
        Request::Lock => {
            *session = None;
            lock::broadcast().context("Browser locked, could not notify other Riegel windows")?;
            json!({})
        }
        Request::Match { url } => password_matches(&open(session)?, &url),
        Request::LoginList { origin } => {
            let (vault, file) = snapshot(session, &VaultStore::open()?)?;
            let revision = B64URL.encode(Sha256::digest(file.data.as_bytes()));
            json!({ "matches": password_matches(&vault, &origin), "revision": revision })
        }
        Request::Generate => {
            open(session)?;
            return Ok(Response::Credentials {
                username: Zeroizing::default(),
                password: riegel_core::generate_password(20, true)?,
            });
        }
        Request::SaveLogin {
            origin,
            revision,
            entry,
            username,
            password,
        } => {
            use riegel_core::{EntryInput, MatchMode};
            let password = Zeroizing::new(password);
            let site = url::Url::parse(&origin)?;
            if site.scheme() != "https" || site.origin().ascii_serialization() != origin || password.is_empty() {
                bail!("Choose an HTTPS site and enter a password.");
            }
            let store = VaultStore::open()?;
            let (mut vault, file) = snapshot(session, &store)?;
            if B64URL.encode(Sha256::digest(file.data.as_bytes())) != revision {
                bail!("Vault changed. Reopen Riegel and try again.");
            }
            let expected = entry.map(|id| vault.get(id).cloned()).transpose()?;
            let id = store.modify(&mut vault, |v| {
                if let Some(old) = expected {
                    crate::require_raw_access(v, old.id)?;
                    if v.get(old.id)? != &old || !old.matches_url(&origin) || old.username != username {
                        bail!("Login changed or does not match this site.");
                    }
                    v.update(
                        old.id,
                        EntryInput {
                            name: old.name.clone(),
                            url: old.url.clone(),
                            username,
                            password: password.to_string(),
                            notes: old.notes.clone(),
                            otp: old.otp.clone(),
                            match_mode: old.match_mode,
                        },
                    )?;
                    Ok(old.id)
                } else {
                    if v.matching(&origin)
                        .iter()
                        .any(|e| e.username == username && !e.password.is_empty())
                    {
                        bail!("This login already exists. Choose Update instead.");
                    }
                    Ok(v.add(EntryInput {
                        name: site.host_str().context("missing site")?.into(),
                        url: Some(origin),
                        username,
                        password: password.to_string(),
                        match_mode: MatchMode::Exact,
                        notes: String::new(),
                        otp: None,
                    })
                    .id)
                }
            })?;
            sync_in_background(store, &vault);
            json!({ "id": id })
        }
        Request::Credentials { entry, url } => {
            // Check and fetch from the same snapshot, so an edit in between
            // can't swap in another site's password.
            let vault = open(session)?;
            crate::require_raw_access(&vault, entry)?;
            let e = vault.get(entry)?;
            if !e.matches_url(&url) {
                bail!("entry does not match this site");
            }
            if let Some(s) = session {
                s.expires = Instant::now() + IDLE_LOCK;
            }
            return Ok(Response::Credentials {
                username: Zeroizing::new(e.username.clone()),
                password: Zeroizing::new(e.password.clone()),
            });
        }
        Request::Otp { entry, url } => {
            let vault = open(session)?;
            crate::require_raw_access(&vault, entry)?;
            let e = vault.get(entry)?;
            if !e.matches_url(&url) {
                bail!("entry does not match this site");
            }
            let secret = e.otp.as_deref().context("no one-time code stored for this entry")?;
            let code = riegel_core::Otp::parse(secret)?.now();
            if let Some(s) = session {
                s.expires = Instant::now() + IDLE_LOCK;
            }
            json!({ "code": code.code, "remaining": code.remaining })
        }
        req @ (Request::PasskeyMatch { .. } | Request::PasskeyGet { .. } | Request::PasskeyCreate { .. }) => {
            let reason = match &req {
                Request::PasskeyCreate { rp_id, .. } => format!("create a passkey for {}", biometric::quoted(rp_id)),
                Request::PasskeyGet { rp_id, .. } => format!("sign in to {} with a passkey", biometric::quoted(rp_id)),
                // Asks for no check.
                _ => String::new(),
            };
            // No sensor usable right now counts as no biometrics.
            let check = |path: &Path| match biometric::name() {
                Some(_) => biometric::load(path, &reason),
                None => Err(biometric::Unavailable("no biometric sensor is available right now").into()),
            };
            return passkey_request(req, session, &VaultStore::open()?, &check);
        }
    }))
}

/// Entries to offer for filling on `url`. An entry with only a passkey fills
/// nothing here; `passkey_match` offers it.
fn password_matches(vault: &Vault, url: &str) -> Value {
    let entries: Vec<Value> = vault
        .matching(url)
        .into_iter()
        .filter(|e| e.passkey.is_none() || !e.password.is_empty() || e.otp.is_some())
        .map(|e| json!({ "id": e.id, "name": e.name, "username": e.username, "otp": e.otp.is_some() }))
        .collect();
    json!(entries)
}

/// A fresh biometric check of the vault at the path: its key, or why not.
type Check<'a> = &'a dyn Fn(&Path) -> Result<VaultKey>;

/// Passkey requests against `store` (the active vault). Every one checks
/// `origin` against `rp_id`; a passkey is only used for its own rp id.
fn passkey_request(req: Request, session: &mut Option<Session>, store: &VaultStore, check: Check) -> Result<Response> {
    let b64 = |v: &[u8]| B64URL.encode(v);
    let value = match req {
        Request::PasskeyMatch { origin, rp_id, allow } => {
            allowed(&origin, &rp_id)?;
            let allow = allow.iter().map(|c| decode(c)).collect::<Result<Vec<_>>>()?;
            let found: Vec<Value> = open_at(session, store)?
                .passkeys_for(&rp_id, &allow)
                .into_iter()
                .map(|(entry, name, user_name, _)| json!({ "entry": entry, "name": name, "user_name": user_name }))
                .collect();
            return Ok(Response::Value(json!(found)));
        }
        Request::PasskeyGet {
            origin,
            rp_id,
            challenge,
            entry,
            user_verification,
        } => {
            allowed(&origin, &rp_id)?;
            let challenge = decode(&challenge)?;
            let vault = open_at(session, store)?;
            let p = vault
                .get(entry)?
                .usable_passkey()
                .filter(|p| p.rp_id == rp_id)
                .context("this entry has no passkey for this site")?;
            let uv = user_verified(check, store.path(), vault.key(), user_verification)?;
            let client_data = passkey::client_data_json(ClientDataKind::Get, &challenge, &origin);
            let a = passkey::assertion(&p, &Sha256::digest(&client_data), uv);
            json!({
                "credential_id": b64(&a.credential_id),
                "client_data_json": b64(&client_data),
                "authenticator_data": b64(&a.authenticator_data),
                "signature": b64(&a.signature),
                "user_handle": b64(&a.user_handle),
            })
        }
        Request::PasskeyCreate {
            origin,
            rp_id,
            user_id,
            user_name,
            user_display_name,
            challenge,
            algorithms,
            exclude,
            user_verification,
        } => {
            allowed(&origin, &rp_id)?;
            let alg = passkey::Algorithm::choose(&algorithms).ok_or(Refusal {
                code: "unsupported_algorithm",
                message: "this site accepts no kind of passkey that Riegel can create",
            })?;
            let (user_id, challenge) = (decode(&user_id)?, decode(&challenge)?);
            if user_id.is_empty() || user_id.len() > 64 {
                bail!("the user id must be 1 to 64 bytes");
            }
            let exclude = exclude.iter().map(|c| decode(c)).collect::<Result<Vec<_>>>()?;
            let excluded = || Refusal {
                code: "excluded",
                message: "Riegel already has a passkey for this account on this site",
            };
            let vault = open_at(session, store)?;
            if vault.has_excluded(&rp_id, &exclude) {
                return Err(excluded().into());
            }
            let uv = user_verified(check, store.path(), vault.key(), user_verification)?;
            let created = Passkey::create(
                alg,
                &rp_id,
                &user_id,
                &user_name,
                &user_display_name,
                riegel_core::now_ms() / 1000,
            );
            // Decided on the file that is written, under the vault lock.
            let (entry, saved) = store.modify_with_key(vault.key(), |v| {
                if v.has_excluded(&rp_id, &exclude) {
                    return Err(excluded().into());
                }
                let target = v.suggest_entry_for_passkey(&rp_id, &user_name);
                Ok((v.save_passkey(&created, target)?, v.clone()))
            })?;
            sync_in_background(VaultStore::at(store.path().to_owned()), &saved);
            let client_data = passkey::client_data_json(ClientDataKind::Create, &challenge, &origin);
            let r = passkey::registration(&created, &Sha256::digest(&client_data), uv);
            json!({
                "entry": entry,
                "credential_id": b64(&r.credential_id),
                "client_data_json": b64(&client_data),
                "attestation_object": b64(&r.attestation_object),
                "authenticator_data": b64(&r.authenticator_data),
                "public_key": b64(&r.public_key_spki_der),
                "algorithm": alg.cose(),
            })
        }
        _ => unreachable!("only passkey requests come here"),
    };
    if let Some(s) = session {
        s.expires = Instant::now() + IDLE_LOCK;
    }
    Ok(Response::Value(value))
}

fn allowed(origin: &str, rp_id: &str) -> Result<()> {
    if !passkey::rp_id_allowed(origin, rp_id) {
        bail!("{origin} may not use passkeys of {rp_id}");
    }
    Ok(())
}

fn decode(b64url: &str) -> Result<Vec<u8>> {
    B64URL.decode(b64url).context("not base64url")
}

/// Whether the vault has a biometric key (macOS can tell without asking).
fn enrolled(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    return biometric::has(path);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        true
    }
}

/// User verification for one passkey request, from a fresh biometric check
/// (`check`) that must give this vault's `key`; never from the unlock of the
/// session. Without biometrics for this vault the user is not verified, and
/// a request that requires it is refused ([`NO_BIOMETRICS`]); the same with
/// no usable sensor right now ([`NO_SENSOR`]). A cancelled or
/// failed check refuses the request.
fn user_verified(check: Check, path: &Path, key: &VaultKey, requirement: Verification) -> Result<bool> {
    match check(path) {
        Ok(k) if *k == **key => Ok(true),
        Ok(_) => bail!("biometric key does not match the vault — re-run `riegel biometric enable`"),
        Err(e) if e.chain().any(|c| c.is::<biometric::NotEnrolled>()) => {
            if requirement == Verification::Required {
                return Err(NO_BIOMETRICS.into());
            }
            Ok(false)
        }
        Err(e) if e.chain().any(|c| c.is::<biometric::Unavailable>()) => {
            if requirement == Verification::Required {
                return Err(NO_SENSOR.into());
            }
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Syncs the vault just unlocked: `store` is captured here, so switching
/// the active vault meanwhile can't point the sync at another vault's file.
/// Errors go to stderr (the browser's log), never into a response; stdout
/// is the messaging channel.
fn sync_in_background(store: VaultStore, vault: &Vault) {
    if vault.sync_config().is_none() {
        return;
    }
    let key = vault.key().clone();
    std::thread::spawn(move || {
        if let Err(e) = sync::sync(&store, &key) {
            eprintln!("riegel: sync failed: {e:#}");
        }
    });
}

fn open(session: &mut Option<Session>) -> Result<Vault> {
    open_at(session, &VaultStore::open()?)
}

/// `store` is the active vault.
fn open_at(session: &mut Option<Session>, store: &VaultStore) -> Result<Vault> {
    Ok(snapshot(session, store)?.0)
}

// Bind the popup's edit to the encrypted file it displayed, including when
// the active vault changes. Never send a digest of plaintext to the popup.
fn snapshot(session: &mut Option<Session>, store: &VaultStore) -> Result<(Vault, riegel_core::VaultFile)> {
    let Some(s) = session else { bail!("locked") };
    // Another vault became active: this session is over.
    if store.path() != s.path {
        *session = None;
        bail!("locked");
    }
    let file = store.load()?;
    match Vault::unlock_with_key(&file, s.key.clone()) {
        Ok(vault) => Ok((vault, file)),
        // Key rotated or vault replaced: this session is over.
        Err(riegel_core::Error::Unlock) => {
            *session = None;
            bail!("locked")
        }
        Err(e) => Err(e.into()),
    }
}

fn read_message(r: &mut impl Read) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    }
    let len = u32::from_ne_bytes(len);
    if len > MAX_INCOMING {
        bail!("message too large: {len} bytes");
    }
    let mut buf = Zeroizing::new(vec![0u8; len as usize]);
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_message(w: &mut impl Write, bytes: &[u8]) -> Result<()> {
    w.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    w.write_all(bytes)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_to_another_file_with_the_same_key_locks() {
        let dir = tempfile::tempdir().unwrap();
        let a = VaultStore::at(dir.path().join("a.json"));
        let vault = a.create("pw").unwrap();
        // The same vault joined twice: a second file with the same key.
        let b = VaultStore::at(dir.path().join("b.json"));
        std::fs::copy(a.path(), b.path()).unwrap();

        let mut session = Some(Session::new(&a, vault.key().clone()));
        assert!(open_at(&mut session, &a).is_ok());
        assert!(open_at(&mut session, &b).is_err());
        assert!(session.is_none());
    }

    /// Links are for the desktop app: the browser gets the vault it unlocked, never one it links.
    #[test]
    fn a_vault_with_links_opens_only_itself() {
        let dir = tempfile::tempdir().unwrap();
        let a = VaultStore::at(dir.path().join("a.json"));
        let b = VaultStore::at(dir.path().join("b.json"));
        let mut vault = a.create("pw").unwrap();
        let mut linked = b.create("other").unwrap();
        b.modify(&mut linked, |v| Ok(v.add(input("in b")).id)).unwrap();
        a.modify(&mut vault, |v| Ok(v.link(b.path().to_owned(), linked.key())?))
            .unwrap();

        let mut session = Some(Session::new(&a, vault.key().clone()));
        let opened = open_at(&mut session, &a).unwrap();
        assert_eq!(opened.links().len(), 1);
        assert!(opened.entries().is_empty());
        assert_eq!(password_matches(&opened, "https://github.com/login"), json!([]));
    }

    fn input(password: &str) -> riegel_core::EntryInput {
        riegel_core::EntryInput {
            name: "GitHub".into(),
            url: Some("https://github.com".into()),
            username: "octocat".into(),
            password: password.into(),
            notes: String::new(),
            match_mode: Default::default(),
            otp: None,
        }
    }

    fn credentials(session: &mut Option<Session>, entry: Uuid, url: &str) -> Result<String> {
        match handle(Request::Credentials { entry, url: url.into() }, session)? {
            Response::Credentials { password, .. } => Ok(password.to_string()),
            Response::Value(v) => panic!("unexpected {v}"),
        }
    }

    /// After a restore the host hands out the restored password; an entry
    /// whose match mode this build doesn't know matches no site at all.
    #[test]
    fn credentials_follow_a_restore_and_skip_unsupported_match_modes() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("v.json"));
        let mut vault = store.create("pw").unwrap();
        let id = store.modify(&mut vault, |v| Ok(v.add(input("first")).id)).unwrap();
        store
            .modify(&mut vault, |v| Ok(v.update(id, input("second"))?))
            .unwrap();
        // `handle` opens the active vault. SAFETY: no other test in this
        // binary reads the environment.
        unsafe { std::env::set_var("RIEGEL_VAULT", store.path()) };
        let mut session = Some(Session::new(&store, vault.key().clone()));
        assert_eq!(
            credentials(&mut session, id, "https://github.com/login").unwrap(),
            "second"
        );

        let history = vault.history(id).unwrap();
        let first = history
            .iter()
            .find(|h| h.fields.iter().any(|f| f == "password") && h.values.0.get("password") == Some(&json!("first")))
            .unwrap()
            .op;
        store
            .modify(&mut vault, |v| Ok(v.restore(id, first).map(|_| ())?))
            .unwrap();
        assert_eq!(
            credentials(&mut session, id, "https://github.com/login").unwrap(),
            "first"
        );

        store
            .modify(&mut vault, |v| {
                Ok(v.set_agent_access(id, riegel_core::AgentAccess::ProxyOnly)?)
            })
            .unwrap();
        assert_eq!(password_matches(&vault, "https://github.com/login"), json!([]));
        assert!(credentials(&mut session, id, "https://github.com/login").is_err());
        store
            .modify(&mut vault, |v| {
                Ok(v.set_agent_access(id, riegel_core::AgentAccess::Off)?)
            })
            .unwrap();

        // A newer build set a match mode this one doesn't know.
        let op = riegel_core::log::Op::write(
            vault.vault_id(),
            riegel_core::log::Body {
                device: Uuid::new_v4(),
                time: riegel_core::now_ms() / 1000,
                entry: id,
                fields: [(
                    "match_mode".to_owned(),
                    riegel_core::log::FieldValue {
                        rev: riegel_core::log::MAX_REV,
                        value: json!("regex"),
                    },
                )]
                .into(),
            },
        )
        .unwrap();
        let mut theirs = serde_json::to_value(vault.shared_payload()).unwrap();
        theirs["ops"].as_array_mut().unwrap().push(op.text.0.clone().into());
        let theirs: riegel_core::Payload = serde_json::from_value(theirs).unwrap();
        store.modify(&mut vault, |v| Ok(v.merge(&theirs)?)).unwrap();
        assert_eq!(vault.get(id).unwrap().match_mode, riegel_core::MatchMode::Unsupported);
        let Response::Value(found) = handle(
            Request::Match {
                url: "https://github.com/login".into(),
            },
            &mut session,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(found, json!([]));
        assert!(credentials(&mut session, id, "https://github.com/login").is_err());
    }

    #[test]
    fn framing_round_trips() {
        let mut buf = Vec::new();
        write_message(&mut buf, br#"{"cmd":"status"}"#).unwrap();
        let msg = read_message(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&msg).unwrap(), json!({"cmd": "status"}));
        assert!(read_message(&mut &[][..]).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_messages() {
        let len = (MAX_INCOMING + 1).to_ne_bytes();
        assert!(read_message(&mut &len[..]).is_err());
    }

    #[test]
    fn parses_requests() {
        let env: Envelope = serde_json::from_value(json!({"id": 1, "cmd": "match", "url": "https://x.io"})).unwrap();
        assert!(matches!(env.request, Request::Match { url } if url == "https://x.io"));
    }

    #[test]
    fn request_fields_do_not_collide_with_envelope_id() {
        let entry = Uuid::new_v4();
        let env: Envelope =
            serde_json::from_value(json!({"id": 7, "cmd": "credentials", "entry": entry, "url": "https://x.io"}))
                .unwrap();
        assert_eq!(env.id, json!(7));
        assert!(matches!(env.request, Request::Credentials { entry: e, .. } if e == entry));
    }

    /// A vault with one entry for example.com, unlocked in a session.
    fn passkey_vault(dir: &Path) -> (VaultStore, Option<Session>, Uuid) {
        let store = VaultStore::at(dir.join("v.json"));
        let mut vault = store.create("pw").unwrap();
        let mut entry = input("pw");
        entry.url = Some("https://example.com".into());
        let id = store.modify(&mut vault, |v| Ok(v.add(entry).id)).unwrap();
        let session = Some(Session::new(&store, vault.key().clone()));
        (store, session, id)
    }

    fn b64(v: &[u8]) -> String {
        B64URL.encode(v)
    }

    fn create(origin: &str, rp_id: &str, verification: Verification) -> Request {
        Request::PasskeyCreate {
            origin: origin.into(),
            rp_id: rp_id.into(),
            user_id: b64(b"user-1"),
            user_name: "octocat".into(),
            user_display_name: "Octo Cat".into(),
            challenge: b64(b"create challenge"),
            algorithms: vec![-7, -257],
            exclude: Vec::new(),
            user_verification: verification,
        }
    }

    fn get(origin: &str, rp_id: &str, entry: Uuid, verification: Verification) -> Request {
        Request::PasskeyGet {
            origin: origin.into(),
            rp_id: rp_id.into(),
            challenge: b64(b"get challenge"),
            entry,
            user_verification: verification,
        }
    }

    fn value(r: Result<Response>) -> Value {
        match r.unwrap() {
            Response::Value(v) => v,
            Response::Credentials { .. } => panic!("unexpected credentials"),
        }
    }

    fn bytes(v: &Value, field: &str) -> Vec<u8> {
        B64URL.decode(v[field].as_str().unwrap()).unwrap()
    }

    fn not_enrolled(_: &Path) -> Result<VaultKey> {
        Err(biometric::NotEnrolled("not enabled").into())
    }

    fn code(e: anyhow::Error) -> &'static str {
        e.chain()
            .find_map(|c| c.downcast_ref::<Refusal>())
            .map_or("", |r| r.code)
    }

    #[test]
    fn user_verified_is_set_only_after_a_check_for_that_request() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut session, _) = passkey_vault(dir.path());
        let key = session.as_ref().unwrap().key.clone();
        let checks = std::cell::Cell::new(0);
        let touch = |_: &Path| {
            checks.set(checks.get() + 1);
            Ok(key.clone())
        };
        let origin = "https://example.com";
        let created = value(passkey_request(
            create(origin, "example.com", Verification::Preferred),
            &mut session,
            &store,
            &touch,
        ));
        assert_eq!(bytes(&created, "authenticator_data")[32] & 0x04, 0x04);
        let entry: Uuid = serde_json::from_value(created["entry"].clone()).unwrap();
        for n in 2..4 {
            let got = value(passkey_request(
                get(origin, "example.com", entry, Verification::Preferred),
                &mut session,
                &store,
                &touch,
            ));
            assert_eq!(bytes(&got, "authenticator_data")[32] & 0x04, 0x04);
            assert_eq!(checks.get(), n, "one check per request, also within the session");
        }
        // Without biometrics for this vault: not verified, nothing cached.
        let got = value(passkey_request(
            get(origin, "example.com", entry, Verification::Discouraged),
            &mut session,
            &store,
            &not_enrolled,
        ));
        assert_eq!(bytes(&got, "authenticator_data")[32] & 0x04, 0);
        // No sensor right now (lid closed): not verified; when required,
        // refused for the browser to take over, saying "not available", not
        // "not set up".
        let lid_closed = |_: &Path| -> Result<VaultKey> { Err(biometric::Unavailable("lid closed").into()) };
        let got = value(passkey_request(
            get(origin, "example.com", entry, Verification::Preferred),
            &mut session,
            &store,
            &lid_closed,
        ));
        assert_eq!(bytes(&got, "authenticator_data")[32] & 0x04, 0);
        let e = passkey_request(
            get(origin, "example.com", entry, Verification::Required),
            &mut session,
            &store,
            &lid_closed,
        )
        .err()
        .unwrap();
        let message = format!("{e:#}");
        assert_eq!(code(e), "uv_unavailable");
        assert!(message.contains("not available right now"), "{message}");
        // A cancelled check, or one that yields another key, refuses.
        let cancelled = |_: &Path| -> Result<VaultKey> { bail!("Touch ID cancelled") };
        let other = |_: &Path| Ok(riegel_core::new_key());
        for check in [&cancelled as Check, &other] {
            assert!(
                passkey_request(
                    get(origin, "example.com", entry, Verification::Preferred),
                    &mut session,
                    &store,
                    check
                )
                .is_err()
            );
        }
    }

    #[test]
    fn required_verification_without_biometrics_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut session, _) = passkey_vault(dir.path());
        let origin = "https://example.com";
        let e = passkey_request(
            create(origin, "example.com", Verification::Required),
            &mut session,
            &store,
            &not_enrolled,
        )
        .err()
        .unwrap();
        assert_eq!(code(e), "uv_unavailable");
        assert!(
            open_at(&mut session, &store)
                .unwrap()
                .passkeys_for("example.com", &[])
                .is_empty()
        );

        let created = value(passkey_request(
            create(origin, "example.com", Verification::Preferred),
            &mut session,
            &store,
            &not_enrolled,
        ));
        assert_eq!(bytes(&created, "authenticator_data")[32] & 0x04, 0, "UV=0");
        let entry: Uuid = serde_json::from_value(created["entry"].clone()).unwrap();
        let e = passkey_request(
            get(origin, "example.com", entry, Verification::Required),
            &mut session,
            &store,
            &not_enrolled,
        )
        .err()
        .unwrap();
        assert_eq!(code(e), "uv_unavailable");
    }

    #[test]
    fn a_passkey_is_never_released_to_another_site() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut session, id) = passkey_vault(dir.path());
        let created = value(passkey_request(
            create("https://example.com", "example.com", Verification::Preferred),
            &mut session,
            &store,
            &not_enrolled,
        ));
        assert_eq!(created["entry"], json!(id), "saved on the entry for the site");
        let checks = std::cell::Cell::new(0);
        let counted = |_: &Path| -> Result<VaultKey> {
            checks.set(checks.get() + 1);
            Err(biometric::NotEnrolled("not enabled").into())
        };
        // Another site naming this rp id, or its own, or a sibling.
        for (origin, rp_id) in [
            ("https://evil.example.org", "example.com"),
            ("https://evil.example.org", "evil.example.org"),
            ("https://evilexample.com", "evilexample.com"),
            ("http://example.com", "example.com"),
            ("https://login.example.com", "login.example.com"),
        ] {
            let req = get(origin, rp_id, id, Verification::Preferred);
            assert!(
                passkey_request(req, &mut session, &store, &counted).is_err(),
                "{origin} {rp_id}"
            );
            let req = Request::PasskeyMatch {
                origin: origin.into(),
                rp_id: rp_id.into(),
                allow: Vec::new(),
            };
            let found = passkey_request(req, &mut session, &store, &counted);
            assert!(found.is_err() || value(found) == json!([]), "{origin} {rp_id}");
        }
        assert_eq!(checks.get(), 0, "refused before any prompt");

        // The page's own site on a subdomain may use it.
        let req = Request::PasskeyMatch {
            origin: "https://login.example.com".into(),
            rp_id: "example.com".into(),
            allow: Vec::new(),
        };
        let found = value(passkey_request(req, &mut session, &store, &counted));
        assert_eq!(
            found,
            json!([{ "entry": id, "name": "GitHub", "user_name": "octocat" }])
        );
    }

    #[test]
    fn the_host_builds_client_data_from_the_extension_origin() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut session, _) = passkey_vault(dir.path());
        let origin = "https://login.example.com:8443";
        let created = value(passkey_request(
            create(origin, "example.com", Verification::Preferred),
            &mut session,
            &store,
            &not_enrolled,
        ));
        assert_eq!(
            String::from_utf8(bytes(&created, "client_data_json")).unwrap(),
            format!(
                r#"{{"type":"webauthn.create","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
                b64(b"create challenge")
            )
        );
        assert_eq!(created["algorithm"], json!(-7));
        let entry: Uuid = serde_json::from_value(created["entry"].clone()).unwrap();
        let got = value(passkey_request(
            get(origin, "example.com", entry, Verification::Preferred),
            &mut session,
            &store,
            &not_enrolled,
        ));
        assert_eq!(
            String::from_utf8(bytes(&got, "client_data_json")).unwrap(),
            format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
                b64(b"get challenge")
            )
        );
        assert_eq!(bytes(&got, "user_handle"), b"user-1");
        // Only an origin as the browser serializes it.
        for odd in ["https://login.example.com:8443/", "https://LOGIN.example.com:8443"] {
            let req = get(odd, "example.com", entry, Verification::Preferred);
            assert!(passkey_request(req, &mut session, &store, &not_enrolled).is_err());
        }
        // A second passkey for an excluded credential is refused.
        let mut again = create(origin, "example.com", Verification::Preferred);
        if let Request::PasskeyCreate { exclude, .. } = &mut again {
            exclude.push(created["credential_id"].as_str().unwrap().into());
        }
        let e = passkey_request(again, &mut session, &store, &not_enrolled)
            .err()
            .unwrap();
        assert_eq!(code(e), "excluded");
    }

    #[test]
    fn password_matches_skip_entries_with_only_a_passkey() {
        let dir = tempfile::tempdir().unwrap();
        let (store, mut session, id) = passkey_vault(dir.path());
        // Saved on a new entry with an empty password (no entry for this user).
        let mut req = create("https://example.com", "example.com", Verification::Preferred);
        if let Request::PasskeyCreate { user_name, .. } = &mut req {
            *user_name = "other".into();
        }
        let created = value(passkey_request(req, &mut session, &store, &not_enrolled));
        let only_passkey: Uuid = serde_json::from_value(created["entry"].clone()).unwrap();
        assert_ne!(only_passkey, id);
        let found = password_matches(&open_at(&mut session, &store).unwrap(), "https://example.com/login");
        assert_eq!(found.as_array().unwrap().len(), 1);
        assert_eq!(found[0]["id"], json!(id));
        let req = Request::PasskeyMatch {
            origin: "https://example.com".into(),
            rp_id: "example.com".into(),
            allow: Vec::new(),
        };
        let found = value(passkey_request(req, &mut session, &store, &not_enrolled));
        assert_eq!(found[0]["entry"], json!(only_passkey));
    }

    #[test]
    fn parses_passkey_requests() {
        let env: Envelope = serde_json::from_value(json!({
            "id": 1, "cmd": "passkey_get", "origin": "https://x.io", "rp_id": "x.io",
            "challenge": "AA", "entry": Uuid::nil(), "user_verification": "required"
        }))
        .unwrap();
        assert!(matches!(
            env.request,
            Request::PasskeyGet {
                user_verification: Verification::Required,
                ..
            }
        ));
        let env: Envelope = serde_json::from_value(json!({
            "id": 2, "cmd": "passkey_create", "origin": "https://x.io", "rp_id": "x.io", "rp_name": "X",
            "user_id": "AA", "user_name": "u", "user_display_name": "U", "challenge": "AA",
            "algorithms": [-7], "user_verification": "discouraged"
        }))
        .unwrap();
        assert!(matches!(env.request, Request::PasskeyCreate { .. }));
    }
}
