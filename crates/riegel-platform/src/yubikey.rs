//! YubiKey unlock (any FIDO2 key with the `hmac-secret` extension). Like
//! Windows Hello: a secret that only exists after a touch on the key seals
//! the vault key, stored next to the vault in `<vault>.yubikeys.json`.
//!
//! One salt per vault, so a single request listing every registered
//! credential works with whichever key is plugged in. Credentials are
//! non-resident and need only a touch (no PIN), so the key's secret is the
//! same at enrolment and unlock.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use riegel_core::{KEY_LENGTH, VaultFile, VaultKey, open_key, seal_key};
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
struct Records {
    /// base64, 32 bytes; empty until the first key is added.
    salt: String,
    keys: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    name: String,
    /// base64 FIDO credential id.
    credential: String,
    /// Vault key sealed with the key's hmac-secret output.
    sealed: String,
}

fn records_path(vault: &Path) -> PathBuf {
    vault.with_extension("yubikeys.json")
}

/// The records, none without a file. A file there that is not YubiKey
/// records (the name follows from the vault's, so it may be another
/// vault's file) is an error naming it, never read as empty.
fn read(vault: &Path) -> Result<Records> {
    let path = records_path(vault);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| {
            anyhow::anyhow!(
                "{} is not a YubiKey record file; it is left as it is (move it away to use YubiKeys with this vault)",
                path.display()
            )
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Records::default()),
        Err(e) => Err(e.into()),
    }
}

/// Atomic write (fresh 0600 temp file, rename). Call under the vault lock.
/// Refuses to replace or delete a file that is not YubiKey records.
fn write(vault: &Path, records: &Records) -> Result<()> {
    read(vault)?;
    let path = records_path(vault);
    if records.keys.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let dir = path.parent().context("vault path has no parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    std::io::Write::write_all(&mut tmp, &serde_json::to_vec_pretty(records)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| e.error)?;
    Ok(())
}

fn salt(records: &Records) -> Result<[u8; 32]> {
    B64.decode(&records.salt)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad YubiKey salt"))
}

/// Names of the registered keys.
pub fn registered(vault: &Path) -> Vec<String> {
    read(vault)
        .map(|r| r.keys.into_iter().map(|k| k.name).collect())
        .unwrap_or_default()
}

/// A FIDO key is plugged in. No touch.
pub fn present() -> bool {
    !crate::hardware_unlock_disabled() && device::present()
}

/// Debug builds with `RIEGEL_DEV_NO_HARDWARE`: refuse before any FIDO access.
fn check_enabled() -> Result<()> {
    if crate::hardware_unlock_disabled() {
        bail!("YubiKey unlock is off (RIEGEL_DEV_NO_HARDWARE)");
    }
    Ok(())
}

/// A key is registered for this vault and a FIDO key is plugged in. No touch.
pub fn available(vault: &Path) -> bool {
    !registered(vault).is_empty() && present()
}

/// Registers the plugged-in key (two touches). `pin` only if the key refuses
/// to create a credential without one; unlocking never needs it.
pub fn add(vault: &Path, key: &VaultKey, name: &str, pin: Option<&str>) -> Result<()> {
    check_enabled()?;
    // Touches first, without the vault lock: holding it while waiting would
    // freeze saves in the desktop app.
    let mut records = read(vault)?;
    if records.keys.iter().any(|k| k.name == name) {
        bail!("a key named {name:?} is already registered");
    }
    if records.salt.is_empty() {
        records.salt = B64.encode(device::random32());
    }
    let existing: Vec<Vec<u8>> = records
        .keys
        .iter()
        .filter_map(|k| B64.decode(&k.credential).ok())
        .collect();
    let credential = device::create(&existing, pin)?;
    let (_, secret) = device::hmac(std::slice::from_ref(&credential), &salt(&records)?, &Abort::default())?;

    let _lock = VaultFile::lock(vault)?;
    let salt_used = records.salt;
    records = read(vault)?;
    if records.salt.is_empty() {
        records.salt = salt_used;
    } else if records.salt != salt_used {
        bail!("another key was added meanwhile — run the command again");
    }
    if records.keys.iter().any(|k| k.name == name) {
        bail!("a key named {name:?} is already registered");
    }
    records.keys.push(Record {
        name: name.to_owned(),
        credential: B64.encode(&credential),
        sealed: seal_key(key, &secret)?,
    });
    write(vault, &records)
}

/// Stops a [`load_abortable`] from another thread: the key is told to stop
/// waiting for a touch, and a touch that still arrives releases nothing.
#[derive(Clone, Default)]
pub struct Abort(Arc<Mutex<AbortState>>);

#[derive(Default)]
struct AbortState {
    aborted: bool,
    /// Stops the request on the key; set while one runs.
    stop: Option<Box<dyn Fn() + Send>>,
}

impl Abort {
    pub fn abort(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.aborted = true;
        if let Some(stop) = &state.stop {
            stop();
        }
    }

    pub(crate) fn aborted(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).aborted
    }

    /// `stop` ends the running request (the caller checks [`Abort::aborted`]
    /// before starting one).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn on_abort(&self, stop: impl Fn() + Send + 'static) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).stop = Some(Box::new(stop));
    }
}

/// Waits for a touch on any registered key and returns the vault key.
pub fn load(vault: &Path) -> Result<VaultKey> {
    load_abortable(vault, &Abort::default())
}

/// [`load`] that `abort` can stop.
pub fn load_abortable(vault: &Path, abort: &Abort) -> Result<VaultKey> {
    check_enabled()?;
    let records = read(vault)?;
    if records.keys.is_empty() {
        bail!("no YubiKey registered — run `riegel yubikey add`");
    }
    let ids: Vec<Vec<u8>> = records
        .keys
        .iter()
        .filter_map(|k| B64.decode(&k.credential).ok())
        .collect();
    let (credential, secret) = device::hmac(&ids, &salt(&records)?, abort)?;
    if abort.aborted() {
        bail!("cancelled");
    }
    open(&records, &credential, &secret)
}

fn open(records: &Records, credential: &[u8], secret: &[u8; KEY_LENGTH]) -> Result<VaultKey> {
    let record = records
        .keys
        .iter()
        .find(|k| B64.decode(&k.credential).is_ok_and(|c| c == credential))
        .context("this YubiKey is not registered for this vault")?;
    Ok(open_key(&record.sealed, secret)?)
}

pub fn remove(vault: &Path, name: &str) -> Result<()> {
    let _lock = VaultFile::lock(vault)?;
    let mut records = read(vault)?;
    let before = records.keys.len();
    records.keys.retain(|k| k.name != name);
    if records.keys.len() == before {
        bail!("no YubiKey named {name:?}");
    }
    write(vault, &records)
}

/// Forgets every key, e.g. after the vault key was rotated.
pub fn clear(vault: &Path) -> Result<()> {
    let _lock = VaultFile::lock(vault)?;
    write(vault, &Records::default())
}

/// The key's answer when none of the listed credentials is on it
/// (CTAP2_ERR_NO_CREDENTIALS, 0x2E): another key is plugged in. Not a
/// timeout (0x2F) or a refused touch (0x27), which the library names too.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn no_credentials(e: &anyhow::Error) -> bool {
    format!("{e:#}").contains("CTAP2_ERR_NO_CREDENTIALS")
}

#[cfg(target_os = "macos")]
mod device {
    use anyhow::{Context, Result, bail};
    use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Extension as GetExt;
    use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension as MakeExt;
    use ctap_hid_fido2::fidokey::{GetAssertionArgsBuilder, MakeCredentialArgsBuilder};
    use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory, verifier};
    use riegel_core::KEY_LENGTH;

    const RP_ID: &str = "riegel.local";

    /// The crate prints some unexpected responses with a plain `println!`.
    /// Stdout is the native messaging channel in host mode (and `riegel get`
    /// output in the CLI), so point it at stderr while talking to the key.
    fn quiet_stdout<T>(f: impl FnOnce() -> T) -> T {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        // SAFETY: plain fd juggling on fds 1 and 2; restored before returning.
        let saved = unsafe { libc::dup(1) };
        if saved < 0 {
            return f();
        }
        unsafe { libc::dup2(2, 1) };
        let out = f();
        let _ = std::io::stdout().flush();
        unsafe {
            libc::dup2(saved, 1);
            libc::close(saved);
        }
        out
    }

    // macOS hidapi schedules its process-wide IOHIDManager on the first caller's
    // CFRunLoop. A Tokio blocking thread can retire between unlocks, leaving
    // the next scan with a stale run loop. Keep discovery and open on one
    // process-lifetime thread. Waiting for a touch stays on the caller.
    fn discover<T: Send + 'static>(scan: fn() -> Result<T>) -> Result<T> {
        use std::sync::{LazyLock, mpsc};

        type Job = Box<dyn FnOnce() + Send>;
        static WORKER: LazyLock<mpsc::Sender<Job>> = LazyLock::new(|| {
            let (send, jobs) = mpsc::channel::<Job>();
            std::thread::spawn(move || {
                for job in jobs {
                    job();
                }
            });
            send
        });

        let (reply, result) = mpsc::channel();
        WORKER
            .send(Box::new(move || {
                let _ = reply.send(scan());
            }))
            .map_err(|_| anyhow::anyhow!("YubiKey discovery stopped"))?;
        result.recv().context("YubiKey discovery stopped")?
    }

    #[test]
    fn discovery_stays_on_one_thread_across_short_lived_callers() {
        let caller = || std::thread::spawn(|| discover(|| Ok(std::thread::current().id())).unwrap());
        let first = caller().join().unwrap();
        assert_eq!(caller().join().unwrap(), first);
    }

    fn open() -> Result<FidoKeyHid> {
        discover(|| {
            // Never log to stdout: it's the native messaging channel in host mode.
            // Callers show their own "Touch your YubiKey" prompt.
            let mut cfg = Cfg::init().with_enable_log(false).with_keep_alive_msg_to_stderr(true);
            cfg.enable_keep_alive_msg = false;
            FidoKeyHidFactory::create(&cfg).context("no YubiKey found — plug it in")
        })
    }

    pub fn present() -> bool {
        discover(|| Ok(!ctap_hid_fido2::get_fidokey_devices().is_empty())).unwrap_or(false)
    }

    pub fn random32() -> [u8; 32] {
        verifier::create_challenge()
    }

    pub fn create(exclude: &[Vec<u8>], pin: Option<&str>) -> Result<Vec<u8>> {
        let dev = open()?;
        let challenge = verifier::create_challenge();
        let mut args = MakeCredentialArgsBuilder::new(RP_ID, &challenge).extensions(&[MakeExt::HmacSecret(Some(true))]);
        args = match pin {
            Some(pin) => args.pin(pin),
            None => args.without_pin_and_uv(),
        };
        for id in exclude {
            args = args.exclude_authenticator(id);
        }
        let att =
            quiet_stdout(|| dev.make_credential_with_args(&args.build())).context("YubiKey registration failed")?;
        if !att
            .extensions
            .iter()
            .any(|e| matches!(e, MakeExt::HmacSecret(Some(true))))
        {
            bail!("this key doesn't support hmac-secret");
        }
        Ok(att.credential_descriptor.id)
    }

    /// One touch: the first matching credential's id and hmac-secret output.
    /// `abort` sends the key CTAPHID_CANCEL, which ends the wait for a touch.
    pub fn hmac(credentials: &[Vec<u8>], salt: &[u8; 32], abort: &super::Abort) -> Result<(Vec<u8>, [u8; KEY_LENGTH])> {
        let dev = std::sync::Arc::new(open()?);
        let stop = dev.clone();
        abort.on_abort(move || {
            let _ = stop.cancel_selection();
        });
        if abort.aborted() {
            bail!("cancelled");
        }
        let challenge = verifier::create_challenge();
        let mut args = GetAssertionArgsBuilder::new(RP_ID, &challenge)
            .without_pin_and_uv()
            .extensions(&[GetExt::HmacSecret(Some(*salt))]);
        for id in credentials {
            args = args.add_credential_id(id);
        }
        let assertion = match quiet_stdout(|| dev.get_assertion_with_args(&args.build())) {
            Err(e) if super::no_credentials(&e) => {
                return Err(crate::biometric::Unavailable(
                    "no registered YubiKey is plugged in (the key plugged in is not registered for this vault)",
                )
                .into());
            }
            r => r.context("YubiKey did not answer (not touched, or not registered for this vault)")?,
        }
        .into_iter()
        .next()
        .context("no assertion")?;
        let secret = assertion
            .extensions
            .iter()
            .find_map(|e| match e {
                GetExt::HmacSecret(Some(s)) => Some(*s),
                _ => None,
            })
            .context("YubiKey returned no hmac-secret (needs a PIN? only touch-only keys are supported)")?;
        // A key may omit the credential id when the request listed only one.
        let credential = match (assertion.credential_id.is_empty(), credentials) {
            (true, [only]) => only.clone(),
            (_, _) => assertion.credential_id,
        };
        Ok((credential, secret))
    }
}

#[cfg(not(target_os = "macos"))]
mod device {
    use anyhow::{Result, bail};
    use riegel_core::KEY_LENGTH;

    const UNSUPPORTED: &str = "YubiKey unlock is only supported on macOS for now";

    pub fn present() -> bool {
        false
    }

    pub fn random32() -> [u8; 32] {
        [0; 32]
    }

    pub fn create(_: &[Vec<u8>], _: Option<&str>) -> Result<Vec<u8>> {
        bail!(UNSUPPORTED)
    }

    pub fn hmac(_: &[Vec<u8>], _: &[u8; 32], _: &super::Abort) -> Result<(Vec<u8>, [u8; KEY_LENGTH])> {
        bail!(UNSUPPORTED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "enumerates real HID devices on macOS, no touch required"]
    fn discovery_survives_the_first_callers_exit() {
        assert!(!crate::hardware_unlock_disabled());
        // Simulate the blocking pool retiring the thread between desktop unlocks.
        for _ in 0..16 {
            std::thread::spawn(present).join().unwrap();
        }
    }

    /// As ctap-hid-fido2 words the authenticator's status.
    #[test]
    fn only_an_unknown_credential_counts_as_another_key() {
        let status = |s: &str| anyhow::anyhow!("response_status err = {s}");
        assert!(no_credentials(&status(
            "0x2E CTAP2_ERR_NO_CREDENTIALS    No valid credentials provided."
        )));
        for other in [
            "0x2F CTAP2_ERR_USER_ACTION_TIMEOUT   Timeout waiting for user interaction.",
            "0x27 CTAP2_ERR_OPERATION_DENIED  Not authorized for requested operation.",
            "0x2D CTAP2_ERR_KEEPALIVE_CANCEL  Pending keep alive was cancelled.",
        ] {
            assert!(!no_credentials(&status(other)), "{other}");
        }
        assert!(!no_credentials(&anyhow::anyhow!("read err = 0xFE")));
    }

    #[test]
    fn sealed_key_opens_only_with_its_credential_and_secret() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v.json");
        let key: VaultKey = Zeroizing::new([7; KEY_LENGTH]);
        let secret = [9u8; KEY_LENGTH];
        let records = Records {
            salt: B64.encode([1u8; 32]),
            keys: vec![Record {
                name: "blue".into(),
                credential: B64.encode(b"cred-a"),
                sealed: seal_key(&key, &secret).unwrap(),
            }],
        };
        write(&vault, &records).unwrap();
        let back = read(&vault).unwrap();
        assert_eq!(*open(&back, b"cred-a", &secret).unwrap(), *key);
        assert!(open(&back, b"cred-b", &secret).is_err());
        assert!(open(&back, b"cred-a", &[8; KEY_LENGTH]).is_err());
        assert_eq!(registered(&vault), ["blue"]);

        // Removing the last key deletes the file; a missing file means none.
        remove(&vault, "blue").unwrap();
        assert!(!records_path(&vault).exists());
        assert!(registered(&vault).is_empty());
    }

    /// A file where the records would go that is something else (another
    /// vault, say) is reported by name and never replaced or deleted.
    #[test]
    fn a_foreign_file_at_the_records_path_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("work.json");
        let other = records_path(&vault);
        assert_eq!(other, dir.path().join("work.yubikeys.json"));
        std::fs::write(&other, b"{\"version\":3,\"vault\":\"someone else's\"}").unwrap();
        let Err(err) = read(&vault) else {
            panic!("read as records")
        };
        assert!(format!("{err:#}").contains("work.yubikeys.json"), "{err:#}");
        assert!(clear(&vault).is_err());
        let records = Records {
            salt: B64.encode([1u8; 32]),
            keys: Vec::new(),
        };
        assert!(write(&vault, &records).is_err());
        assert!(remove(&vault, "blue").is_err());
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"{\"version\":3,\"vault\":\"someone else's\"}"
        );
        assert!(registered(&vault).is_empty());
    }
}
