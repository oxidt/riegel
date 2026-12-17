//! Blocking UniFFI API for the iPhone app, a thin layer over `riegel-core`
//! and `riegel-platform`. Call it from a background queue, never the main
//! thread. Mutations go through `VaultStore::modify` like the CLI; this
//! crate adds no rules of its own.
//!
//! Secrets cross the boundary as plain strings and bytes (UniFFI copies
//! them); Rust-side copies are wiped where it owns them. Error messages
//! never contain secrets.

#[cfg(target_os = "macos")]
mod broker;

use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::Context;
use riegel_core::passkey::{self, Passkey};
use riegel_core::{EntryInput, KEY_LENGTH, MatchMode, Otp, Vault, VaultKey};
use riegel_platform::store::VaultStore;
use riegel_platform::{pairing, sync, vaults};
use uuid::Uuid;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Every error carries a message that can be shown to the user as is. None
/// of the sync states is a reason to delete the vault on this device.
#[derive(Debug, uniffi::Error)]
pub enum RiegelError {
    /// Wrong master password (or a damaged vault file).
    WrongPassword {
        message: String,
    },
    /// The stored key (Face ID) no longer opens the vault: it was rotated.
    StoredKeyInvalid {
        message: String,
    },
    /// Not a pairing code (or an old join string, or a recovery kit).
    InvalidOffer {
        message: String,
    },
    /// The pairing code is older than its 10 minutes.
    Expired {
        message: String,
    },
    /// Another device already answered this pairing code.
    AlreadyUsed {
        message: String,
    },
    /// Joining was cancelled on this device.
    Cancelled {
        message: String,
    },
    /// The Mac refused the request (rejected, or the code typed wrong three times).
    Refused {
        message: String,
    },
    /// This device was removed from the vault on another device.
    Removed {
        message: String,
    },
    /// The vault moved to per-device keys elsewhere: pair this device again.
    NeedsPairing {
        message: String,
    },
    /// No key for this device in the synced copy: removed, or the copy is damaged.
    CannotOpen {
        message: String,
    },
    /// The synced copy is older than this device's.
    Rollback {
        message: String,
    },
    /// The synced copy is gone from the bucket.
    RemoteMissing {
        message: String,
    },
    /// The synced copy is there but unreadable or failed verification.
    RemoteDamaged {
        message: String,
    },
    /// The server can't be reached.
    Offline {
        message: String,
    },
    /// Another wait for the same request is already creating the vault.
    InProgress {
        message: String,
    },
    /// The bucket refused the access key.
    AccessDenied {
        message: String,
    },
    /// Written by a newer version of Riegel.
    NewerVersion {
        message: String,
    },
    /// The entry changed (e.g. by a sync) since it was opened for editing.
    ChangedElsewhere {
        message: String,
    },
    NotFound {
        message: String,
    },
    AlreadyExists {
        message: String,
    },
    InvalidInput {
        message: String,
    },
    /// The selected change has no values to restore here (a deletion, a
    /// purge), or the entry is deleted (undelete it first).
    NothingToRestore {
        message: String,
    },
    /// A field was changed too often to change again; recreate the entry.
    FieldLimit {
        message: String,
    },
    /// The entry was purged (deleted for over 90 days): it can't come back.
    Purged {
        message: String,
    },
    /// The selected version left the history (a sync dropped it).
    VersionUnavailable {
        message: String,
    },
    /// Sync failed for another reason; local changes are kept.
    SyncFailed {
        message: String,
    },
    Other {
        message: String,
    },
}

impl RiegelError {
    pub fn message(&self) -> &str {
        match self {
            Self::WrongPassword { message }
            | Self::StoredKeyInvalid { message }
            | Self::InvalidOffer { message }
            | Self::Expired { message }
            | Self::AlreadyUsed { message }
            | Self::Cancelled { message }
            | Self::InProgress { message }
            | Self::Refused { message }
            | Self::Removed { message }
            | Self::NeedsPairing { message }
            | Self::CannotOpen { message }
            | Self::Rollback { message }
            | Self::RemoteMissing { message }
            | Self::RemoteDamaged { message }
            | Self::Offline { message }
            | Self::AccessDenied { message }
            | Self::NewerVersion { message }
            | Self::ChangedElsewhere { message }
            | Self::NotFound { message }
            | Self::AlreadyExists { message }
            | Self::InvalidInput { message }
            | Self::NothingToRestore { message }
            | Self::FieldLimit { message }
            | Self::Purged { message }
            | Self::VersionUnavailable { message }
            | Self::SyncFailed { message }
            | Self::Other { message } => message,
        }
    }
}

impl std::fmt::Display for RiegelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for RiegelError {}

const LEGACY_HERE: &str = "This vault was synced by an earlier version of Riegel. Sync it on your Mac first: \
     the Mac upgrades it to per-device keys. Then connect this iPhone again with a new code from the Mac; the \
     vault stays usable here meanwhile.";

impl From<anyhow::Error> for RiegelError {
    fn from(e: anyhow::Error) -> Self {
        classify(e, |message| Self::Other { message })
    }
}

impl From<riegel_core::Error> for RiegelError {
    fn from(e: riegel_core::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}

/// Maps known error types to one plain sentence and what to do next;
/// anything else goes through `fallback` with the whole chain as its message.
fn classify(e: anyhow::Error, fallback: impl FnOnce(String) -> RiegelError) -> RiegelError {
    use pairing::PairingError as P;
    use riegel_core::Error as Core;
    use sync::Problem;
    if let Some(p) = e.chain().find_map(|c| c.downcast_ref::<P>()) {
        let m = |s: &str| s.to_string();
        return match p {
            P::Expired => RiegelError::Expired {
                message: m("This code has expired. On your Mac, create a new one (Connect a device) and try again."),
            },
            P::AlreadyUsed => RiegelError::AlreadyUsed {
                message: m("This code was already used by another device. On your Mac, create a new one."),
            },
            P::Refused | P::Void | P::WrongCode { .. } => RiegelError::Refused {
                message: m(
                    "Your Mac refused this request. If that wasn't you, nothing happened; otherwise create a \
                            new code on the Mac and type the digits shown here.",
                ),
            },
            P::BadRequest => RiegelError::Other {
                message: m("The request could not be read. Create a new code on your Mac."),
            },
        };
    }
    let m = |s: &str| s.to_string();
    match Problem::of(&e) {
        Problem::Removed => {
            return RiegelError::Removed {
                message: m("This iPhone was removed from sync on another device. Your entries are still here."),
            };
        }
        Problem::CannotOpen => {
            return RiegelError::CannotOpen {
                message: m(
                    "This iPhone can't open the synced copy: it may have been removed from the vault on \
                            another device, or the copy is damaged. Nothing was uploaded; your entries are still here.",
                ),
            };
        }
        Problem::NeedsPairing => {
            return RiegelError::NeedsPairing {
                message: m(
                    "This vault now uses per-device keys. Connect this iPhone again with a new code from \
                            your Mac; your entries here stay usable meanwhile.",
                ),
            };
        }
        Problem::Rollback => {
            return RiegelError::Rollback {
                message: m(
                    "The synced copy is older than this iPhone's. Nothing was changed or uploaded; keep \
                            this vault. On your Mac, “riegel sync repair” can replace the synced copy.",
                ),
            };
        }
        Problem::RemoteMissing => {
            return RiegelError::RemoteMissing {
                message: m(
                    "The synced copy is missing from the bucket. Nothing was uploaded; keep this vault. On \
                            your Mac, “riegel sync repair” can put it back.",
                ),
            };
        }
        Problem::RemoteDamaged | Problem::RemoteTooLarge => {
            return RiegelError::RemoteDamaged {
                message: m(
                    "The synced copy in the bucket is damaged. Nothing was changed or uploaded. Keep this \
                            vault on your iPhone (it may be the only good copy); on your Mac, “riegel sync repair” \
                            can replace the synced copy.",
                ),
            };
        }
        Problem::Unreachable => {
            return RiegelError::Offline {
                message: m("Can't reach the server. Your changes are kept; sync again when you're online."),
            };
        }
        Problem::AccessDenied => {
            return RiegelError::AccessDenied {
                message: m("The bucket refused the access key. Check the sync settings on your Mac."),
            };
        }
        _ => {}
    }
    let message = format!("{e:#}");
    match e.chain().find_map(|c| c.downcast_ref::<Core>()) {
        Some(Core::Unlock) => RiegelError::WrongPassword {
            message: "Wrong master password.".into(),
        },
        Some(Core::Version(_)) => RiegelError::NewerVersion {
            message: "This vault was written by a newer version of Riegel. Update the app.".into(),
        },
        Some(Core::JoinString) => RiegelError::InvalidOffer {
            message: "This is not a Riegel pairing code. On your Mac, use Connect a device and scan or copy the code \
                      it shows."
                .into(),
        },
        Some(Core::SyncConfig(m)) => RiegelError::InvalidOffer {
            message: format!("The pairing code has invalid sync settings: {m}."),
        },
        Some(Core::Otp(_)) => RiegelError::InvalidInput {
            message: "The one-time code secret is not valid. Paste the setup key or otpauth:// link.".into(),
        },
        Some(Core::EmptyPassword) => RiegelError::InvalidInput {
            message: "The master password must not be empty.".into(),
        },
        Some(Core::NotFound) => RiegelError::NotFound {
            message: "The entry no longer exists.".into(),
        },
        Some(Core::NothingToRestore) => RiegelError::NothingToRestore {
            message: "This version has nothing to restore here. If the entry is deleted, restore it from Recently \
                      Deleted first."
                .into(),
        },
        Some(Core::NoSuchVersion) => version_gone(),
        Some(Core::Purged) => RiegelError::Purged {
            message: "This entry was deleted for good and can't be restored.".into(),
        },
        Some(Core::RevLimit(field)) => RiegelError::FieldLimit {
            message: format!("The field “{field}” was changed too often to change again. Create a new entry instead."),
        },
        _ => fallback(message),
    }
}

type Result<T> = std::result::Result<T, RiegelError>;

fn invalid(message: impl Into<String>) -> RiegelError {
    RiegelError::InvalidInput {
        message: message.into(),
    }
}

// ---- start-up and vaults -------------------------------------------------

/// Sets the directory for `vaults.json` and the vault files. Call once at
/// start-up, before anything else; must be an absolute path.
#[uniffi::export]
pub fn set_data_dir(config_dir: String) -> Result<()> {
    let dir = std::path::PathBuf::from(config_dir);
    if !dir.is_absolute() {
        return Err(invalid("The data directory must be an absolute path."));
    }
    std::fs::create_dir_all(&dir).context("creating the data directory")?;
    vaults::set_config_dir(dir);
    Ok(())
}

#[derive(uniffi::Record)]
pub struct VaultInfo {
    pub name: String,
    pub active: bool,
}

/// Vaults on this device whose file exists, in the order they were added.
#[uniffi::export]
pub fn list_vaults() -> Result<Vec<VaultInfo>> {
    let active = vaults::active()?;
    Ok(vaults::list()?
        .into_iter()
        .filter(|v| v.path.exists())
        .map(|v| VaultInfo {
            active: v == active,
            name: v.name,
        })
        .collect())
}

/// The active vault, if its file exists.
#[uniffi::export]
pub fn active_vault() -> Result<Option<String>> {
    let active = vaults::active()?;
    Ok(active.path.exists().then_some(active.name))
}

#[uniffi::export]
pub fn set_active_vault(name: String) -> Result<()> {
    find(&name)?;
    vaults::set_active(&name)?;
    Ok(())
}

/// Forgets the vault and deletes its file from this device. The synced copy
/// stays. Lock its session first.
#[uniffi::export]
pub fn remove_vault(name: String) -> Result<()> {
    let store = find(&name)?;
    // Waits for a running sync or save; afterwards they fail instead of
    // writing the file back, also from a session that outlives this.
    sync::delete_local(&store)?;
    vaults::forget(&name)?;
    Ok(())
}

fn find(name: &str) -> Result<VaultStore> {
    vaults::list()?
        .into_iter()
        .find(|v| v.name == name && v.path.exists())
        .map(|v| VaultStore::at(v.path))
        .ok_or_else(|| RiegelError::NotFound {
            message: format!(
                "There is no vault named “{name}” on this {}.",
                if cfg!(target_os = "macos") { "Mac" } else { "iPhone" }
            ),
        })
}

// ---- joining and unlocking -----------------------------------------------

/// A pairing code, checked without contacting anything.
#[derive(uniffi::Record)]
pub struct OfferInfo {
    /// Unix seconds.
    pub expires_at: u64,
    pub seconds_left: u64,
}

fn now_secs() -> u64 {
    riegel_core::now_ms() / 1000
}

/// What a scanned or pasted text is, before anything is sent. Old join
/// strings and recovery kits get their own message.
#[uniffi::export]
pub fn inspect_offer(text: String) -> Result<OfferInfo> {
    let text = Zeroizing::new(text);
    let trimmed = text.trim();
    if trimmed.starts_with("riegel-sync-1.") {
        return Err(RiegelError::InvalidOffer {
            message: "This is a connection code from an earlier version of Riegel. On your Mac, create a new code \
                      (Connect a device) and scan that one."
                .into(),
        });
    }
    if trimmed.starts_with(riegel_core::pairing::KIT_FAMILY) {
        return Err(RiegelError::InvalidOffer {
            message: "This is a recovery kit. Recovering a vault from a kit isn't supported on iPhone yet: use \
                      “riegel sync recover” on a computer, then connect this iPhone from there."
                .into(),
        });
    }
    let offer = riegel_core::pairing::Offer::decode(trimmed)?;
    let now = now_secs();
    if now >= offer.expires_at() {
        return Err(anyhow::Error::from(pairing::PairingError::Expired).into());
    }
    Ok(OfferInfo {
        expires_at: offer.expires_at(),
        seconds_left: offer.expires_at() - now,
    })
}

/// Where a join attempt stands; cancelling and committing exclude each other.
#[derive(Clone, Copy, PartialEq, Eq)]
enum JoinState {
    Waiting,
    Cancelled,
    /// The vault is being created: too late to cancel.
    Committing,
    Done,
}

/// A request sent to the approving Mac, waiting for its answer. Keeps this
/// device's key pair until it is cancelled or expires, so a failed wait can
/// be retried with the same key.
#[derive(uniffi::Object)]
pub struct JoinAttempt {
    join: pairing::JoinRequest,
    password: Zeroizing<String>,
    state: Mutex<JoinState>,
}

/// Sends this iPhone's pairing request for `offer`, as `device_name`; the
/// master password for the new vault is chosen now, before anything is
/// sent. Then show [`JoinAttempt::code`] and call [`JoinAttempt::await_approval`].
#[uniffi::export]
pub fn begin_join(offer: String, device_name: String, master_password: String) -> Result<Arc<JoinAttempt>> {
    let (offer, password) = (Zeroizing::new(offer), Zeroizing::new(master_password));
    if password.is_empty() {
        return Err(invalid("The master password must not be empty."));
    }
    inspect_offer(offer.to_string())?;
    let name = if device_name.trim().is_empty() {
        "iPhone".to_string()
    } else {
        device_name
    };
    let join = pairing::submit_request(offer.trim(), &name)?;
    Ok(Arc::new(JoinAttempt {
        join,
        password,
        state: Mutex::new(JoinState::Waiting),
    }))
}

#[uniffi::export]
impl JoinAttempt {
    /// The six digits to show; the user types them on the Mac.
    pub fn code(&self) -> String {
        self.join.code().to_string()
    }

    /// Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.join.expires_at()
    }

    /// Cancels unless the vault is already being created: `true` if
    /// cancelled (a running [`JoinAttempt::await_approval`] then returns
    /// [`RiegelError::Cancelled`] within half a second and creates nothing),
    /// `false` if it is too late (the wait then returns the new vault).
    pub fn cancel(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match *state {
            JoinState::Waiting | JoinState::Cancelled => {
                *state = JoinState::Cancelled;
                true
            }
            JoinState::Committing | JoinState::Done => false,
        }
    }

    fn cancelled(&self) -> bool {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) == JoinState::Cancelled
    }

    /// Blocks (off the main thread) until the Mac approves, refuses, the
    /// code expires or [`JoinAttempt::cancel`]. Network trouble while
    /// waiting is retried here. On approval creates the vault on this
    /// device (named as on the Mac, made unique), registers it as active,
    /// then tells the Mac, and returns it unlocked. Any other failure can be
    /// retried by calling this again (same key) until the code expires.
    pub fn await_approval(&self) -> Result<Arc<Session>> {
        let cancelled = || RiegelError::Cancelled {
            message: "Connecting was cancelled. Nothing was added to the vault.".into(),
        };
        let in_progress = || RiegelError::InProgress {
            message: "This device is already creating the vault for this request.".into(),
        };
        if *self.state.lock().unwrap_or_else(|e| e.into_inner()) == JoinState::Committing {
            return Err(in_progress());
        }
        let response = loop {
            if self.cancelled() {
                return Err(cancelled());
            }
            match pairing::poll_response(&self.join) {
                Ok(Some(r)) => break r,
                Ok(None) => {}
                Err(e) if sync::Problem::of(&e) == sync::Problem::Unreachable => {}
                Err(e) => return Err(e.into()),
            }
            for _ in 0..4 {
                if self.cancelled() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        };
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match *state {
                JoinState::Cancelled => return Err(cancelled()),
                JoinState::Done => return Err(invalid("This code was already used to connect a vault.")),
                // Only one wait creates the vault; an overlapping one
                // leaves the first one's state alone.
                JoinState::Committing => return Err(in_progress()),
                JoinState::Waiting => *state = JoinState::Committing,
            }
        }
        let committed = (|| -> Result<Arc<Session>> {
            let name = unique_vault_name(response.vault_name.as_deref().unwrap_or("Vault"))?;
            let store = VaultStore::at(vaults::default_path_for(&name).map_err(|e| invalid(format!("{e:#}")))?);
            let vault = pairing::finish(
                &store,
                &self.join,
                &response,
                &self.password,
                riegel_core::KdfParams::new(),
            )?;
            if let Err(e) = vaults::add_existing_active(&name, store.path()) {
                let _ = std::fs::remove_file(store.path());
                return Err(e.into());
            }
            // Vault and registry are saved: only now does the Mac learn it.
            let _ = pairing::acknowledge(&self.join, &response);
            Ok(Session::new(name, store, vault))
        })();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = if committed.is_ok() {
            JoinState::Done
        } else {
            JoinState::Waiting
        };
        committed
    }
}

/// `base`, or `base 2`, `base 3`, … whichever has no vault on this device yet.
fn unique_vault_name(base: &str) -> Result<String> {
    let taken: Vec<String> = vaults::list()?
        .into_iter()
        .filter(|v| v.path.exists())
        .map(|v| v.name.to_lowercase())
        .collect();
    let base = base.trim();
    let base = if base.is_empty() { "Vault" } else { base };
    let free = |n: &str| {
        !taken.contains(&n.to_lowercase()) && vaults::default_path_for(n).map(|p| !p.exists()).unwrap_or(false)
    };
    if free(base) {
        return Ok(base.to_string());
    }
    (2..100)
        .map(|i| format!("{base} {i}"))
        .find(|n| free(n))
        .ok_or_else(|| invalid("Too many vaults with this name."))
}

#[uniffi::export]
pub fn unlock_with_password(name: String, password: String) -> Result<Arc<Session>> {
    let password = Zeroizing::new(password);
    let store = find(&name)?;
    let vault = store.unlock_password(&password)?;
    Ok(Session::new(name, store, vault))
}

/// With a key from [`Session::vault_key`], e.g. kept behind Face ID.
/// [`RiegelError::StoredKeyInvalid`] when it no longer opens the vault.
#[uniffi::export]
pub fn unlock_with_key(name: String, key: Vec<u8>) -> Result<Arc<Session>> {
    let key = Zeroizing::new(key);
    let store = find(&name)?;
    let stale = || RiegelError::StoredKeyInvalid {
        message: "The saved Face ID key no longer opens this vault (its key was changed). \
                  Unlock with the master password and turn Face ID on again."
            .into(),
    };
    let mut raw: VaultKey = Zeroizing::new([0; KEY_LENGTH]);
    if key.len() != KEY_LENGTH {
        return Err(stale());
    }
    raw.copy_from_slice(&key);
    let vault = Vault::unlock_with_key(&store.load()?, raw).map_err(|e| match e {
        riegel_core::Error::Unlock => stale(),
        e => e.into(),
    })?;
    Ok(Session::new(name, store, vault))
}

/// The Mac's AutoFill extension: whether `name` has the Touch ID key the
/// Riegel app saved, without asking for Touch ID. Always `false` elsewhere
/// (exported everywhere: the bindings are generated once for all targets).
#[uniffi::export]
pub fn has_biometric(name: String) -> Result<bool> {
    let store = find(&name)?;
    #[cfg(target_os = "macos")]
    return Ok(riegel_platform::biometric::has(store.path()));
    #[cfg(not(target_os = "macos"))]
    {
        let _ = store;
        Ok(false)
    }
}

/// The Mac's AutoFill extension: opens `name` with the Touch ID key the
/// Riegel app saved (asks for Touch ID). `None`: there is no key (never
/// turned on, or fingerprints changed); [`RiegelError::Cancelled`] when the
/// user cancelled. Always `None` elsewhere.
#[uniffi::export]
pub fn unlock_with_biometric(name: String) -> Result<Option<Arc<Session>>> {
    #[cfg(target_os = "macos")]
    {
        use riegel_platform::biometric;
        let reason = if biometric::shown_exactly(&name) {
            format!("unlock the vault {} for AutoFill", biometric::quoted(&name))
        } else {
            "unlock the vault for AutoFill".into()
        };
        open_with_stored_key(name, |path| biometric::load(path, &reason))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
        Ok(None)
    }
}

/// [`unlock_with_biometric`] with the keystore passed in (tests).
#[cfg(target_os = "macos")]
fn open_with_stored_key(
    name: String,
    load: impl FnOnce(&std::path::Path) -> anyhow::Result<VaultKey>,
) -> Result<Option<Arc<Session>>> {
    use riegel_platform::biometric::{Cancelled, NotEnrolled};
    let store = find(&name)?;
    let key = match load(store.path()) {
        Ok(key) => key,
        Err(e) if e.is::<NotEnrolled>() => return Ok(None),
        Err(e) if e.is::<Cancelled>() => return Err(RiegelError::Cancelled { message: e.to_string() }),
        Err(e) => return Err(e.into()),
    };
    let vault = Vault::unlock_with_key(&store.load()?, key).map_err(|e| match e {
        riegel_core::Error::Unlock => RiegelError::StoredKeyInvalid {
            message: "The saved Touch ID key no longer opens this vault (its key was changed). \
                      Open Riegel, unlock with the master password and turn Touch ID on again."
                .into(),
        },
        e => e.into(),
    })?;
    Ok(Some(Session::new(name, store, vault)))
}

#[uniffi::export]
pub fn generate_password(length: u32, symbols: bool) -> Result<String> {
    let password = riegel_core::generate_password(length.clamp(4, 128) as usize, symbols)?;
    Ok(password.to_string())
}

// ---- an unlocked vault ---------------------------------------------------

#[derive(Clone, Copy, uniffi::Enum)]
pub enum EntryMatch {
    /// The host and its subdomains.
    Domain,
    /// Only the host.
    Exact,
}

impl From<MatchMode> for EntryMatch {
    fn from(m: MatchMode) -> Self {
        match m {
            // A mode from a newer build shows as the default; saving keeps
            // the stored mode (the core never writes Domain over it).
            MatchMode::Domain | MatchMode::Unsupported => Self::Domain,
            MatchMode::Exact => Self::Exact,
        }
    }
}

impl From<EntryMatch> for MatchMode {
    fn from(m: EntryMatch) -> Self {
        match m {
            EntryMatch::Domain => Self::Domain,
            EntryMatch::Exact => Self::Exact,
        }
    }
}

/// An entry for lists: no secrets.
#[derive(uniffi::Record)]
pub struct EntrySummary {
    pub id: String,
    pub name: String,
    pub username: String,
    pub url: Option<String>,
    pub has_otp: bool,
    pub passkey: Option<PasskeySummary>,
}

/// What may be shown of an entry's passkey; never its key.
#[derive(uniffi::Record)]
pub struct PasskeySummary {
    pub rp_id: String,
    pub user_name: String,
    /// Unix seconds.
    pub created_at: u64,
    /// False for a passkey from a newer version of Riegel: kept, never used.
    pub usable: bool,
}

fn passkey_summary(e: &riegel_core::Entry) -> Option<PasskeySummary> {
    let s = passkey::Summary::of(e.passkey.as_deref()?);
    Some(PasskeySummary {
        rp_id: s.rp_id,
        user_name: s.user_name,
        created_at: s.created_at,
        usable: s.usable,
    })
}

/// One entry with its secrets, for the detail and edit screens.
#[derive(uniffi::Record)]
pub struct EntryDetail {
    pub id: String,
    pub name: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    /// `otpauth://` link or base32 secret.
    pub otp: Option<String>,
    pub match_mode: EntryMatch,
    pub passkey: Option<PasskeySummary>,
    /// Changes with every change of the entry, here or synced (also one that
    /// keeps the change time); pass it to [`Session::update`]. A keyed hash
    /// of the entry: it reveals nothing about its content.
    pub revision: u64,
}

/// What the user enters to add or change an entry.
#[derive(uniffi::Record)]
pub struct EntryFields {
    pub name: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub otp: Option<String>,
    pub match_mode: EntryMatch,
}

impl EntryFields {
    /// Validated like the CLI does; blank optional fields become `None`.
    fn into_input(self) -> Result<EntryInput> {
        let blank_to_none = |s: Option<String>| s.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let input = EntryInput {
            name: self.name.trim().to_owned(),
            url: blank_to_none(self.url),
            username: self.username,
            password: self.password,
            notes: self.notes,
            match_mode: self.match_mode.into(),
            otp: blank_to_none(self.otp),
        };
        if input.name.is_empty() {
            return Err(invalid("Give the entry a name."));
        }
        if let Some(otp) = &input.otp {
            Otp::parse(otp)?;
        }
        Ok(input)
    }
}

#[derive(uniffi::Record)]
pub struct OtpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period_seconds: u64,
}

#[derive(uniffi::Record)]
pub struct SyncSummary {
    /// Changes from the synced copy were merged in.
    pub pulled: bool,
    /// The synced copy was updated.
    pub pushed: bool,
}

/// Where the vault syncs to; never the secret key.
#[derive(uniffi::Record)]
pub struct SyncStatus {
    pub configured: bool,
    /// This device's name in the vault's device list, once it is a member.
    pub device_name: Option<String>,
    /// The verified sync key epoch (0 when not a member).
    pub epoch: u64,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub bucket: Option<String>,
    pub prefix: Option<String>,
    pub vault_id: String,
}

/// An unlocked vault. Dropping it (lock) wipes the key and entries.
#[derive(uniffi::Object)]
pub struct Session {
    name: String,
    store: VaultStore,
    vault: Mutex<Vault>,
}

impl Session {
    fn new(name: String, store: VaultStore, vault: Vault) -> Arc<Self> {
        Arc::new(Self {
            name,
            store,
            vault: Mutex::new(vault),
        })
    }

    fn vault(&self) -> MutexGuard<'_, Vault> {
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn parse_id(id: &str) -> Result<Uuid> {
        id.parse().map_err(|_| RiegelError::NotFound {
            message: "The entry no longer exists.".into(),
        })
    }

    /// Re-reads the vault file (a sync writes it directly).
    fn reload_file(&self) -> anyhow::Result<()> {
        let mut vault = self.vault();
        *vault = Vault::unlock_with_key(&self.store.load()?, vault.key().clone())
            .context("the vault key no longer opens the vault file")?;
        Ok(())
    }
}

/// Identifies one version of an entry: a hash over its whole serialized
/// content, keyed with the vault key so it can't be used to guess secrets.
/// The change time alone is not enough: a merge replaces an entry with
/// another one of the same time when that one's JSON sorts higher.
fn revision(key: &VaultKey, entry: &riegel_core::Entry) -> u64 {
    use sha2::{Digest, Sha256};
    let json = Zeroizing::new(serde_json::to_vec(entry).expect("entry serializes"));
    let mut hash = Sha256::new();
    hash.update(b"riegel:entry-revision:v1");
    hash.update(key.as_slice());
    hash.update(&*json);
    let digest = hash.finalize();
    u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"))
}

/// During a sync a key error is about the vault file (rotated or replaced
/// meanwhile), never a typed password.
fn sync_error(e: anyhow::Error) -> RiegelError {
    let local_key = e
        .chain()
        .any(|c| matches!(c.downcast_ref::<riegel_core::Error>(), Some(riegel_core::Error::Unlock)));
    if local_key {
        return RiegelError::SyncFailed {
            message: format!("{e:#}"),
        };
    }
    classify(e, |message| RiegelError::SyncFailed { message })
}

#[uniffi::export]
impl Session {
    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub fn entries(&self) -> Vec<EntrySummary> {
        self.vault()
            .entries()
            .iter()
            .map(|e| EntrySummary {
                id: e.id.to_string(),
                name: e.name.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                has_otp: e.otp.is_some(),
                passkey: passkey_summary(e),
            })
            .collect()
    }

    pub fn entry(&self, id: String) -> Result<EntryDetail> {
        let vault = self.vault();
        let e = vault.get(Self::parse_id(&id)?)?;
        Ok(EntryDetail {
            id,
            name: e.name.clone(),
            url: e.url.clone(),
            username: e.username.clone(),
            password: e.password.clone(),
            notes: e.notes.clone(),
            otp: e.otp.clone(),
            match_mode: e.match_mode.into(),
            passkey: passkey_summary(e),
            revision: revision(vault.key(), e),
        })
    }

    /// The current one-time code, or `None` when the entry has none.
    pub fn otp_code(&self, id: String) -> Result<Option<OtpCode>> {
        let vault = self.vault();
        let e = vault.get(Self::parse_id(&id)?)?;
        let Some(secret) = &e.otp else {
            return Ok(None);
        };
        let code = Otp::parse(secret)?.now();
        Ok(Some(OtpCode {
            code: code.code,
            remaining_seconds: code.remaining,
            period_seconds: code.period,
        }))
    }

    /// Adds an entry and returns its id. Sync afterwards.
    pub fn add(&self, fields: EntryFields) -> Result<String> {
        let input = fields.into_input()?;
        let mut vault = self.vault();
        let id = self.store.modify(&mut vault, |v| Ok(v.add(input).id))?;
        Ok(id.to_string())
    }

    /// Replaces the entry's fields, unless it changed since it was read
    /// with `revision` ([`RiegelError::ChangedElsewhere`]), like the desktop
    /// editor.
    pub fn update(&self, id: String, revision: u64, fields: EntryFields) -> Result<()> {
        let id = Self::parse_id(&id)?;
        let input = fields.into_input()?;
        let mut vault = self.vault();
        let changed = self.store.modify(&mut vault, |v| {
            if self::revision(v.key(), v.get(id)?) != revision {
                return Ok(true);
            }
            v.update(id, input)?;
            Ok(false)
        })?;
        if changed {
            return Err(RiegelError::ChangedElsewhere {
                message: "This entry was changed elsewhere (probably by a sync) while you were editing it. \
                          Your edit was not saved — close it and edit the latest version."
                    .into(),
            });
        }
        Ok(())
    }

    pub fn remove(&self, id: String) -> Result<()> {
        let id = Self::parse_id(&id)?;
        let mut vault = self.vault();
        self.store.modify(&mut vault, |v| Ok(v.remove(id).map(drop)?))?;
        Ok(())
    }

    /// Pulls, verifies, merges and pushes. Never uploads over a synced copy
    /// it did not accept ([`RiegelError::SyncFailed`],
    /// [`RiegelError::RemoteDamaged`]); refuses a vault still synced with a
    /// version 2 key. Local changes stay either way.
    pub fn sync(&self) -> Result<SyncSummary> {
        // An iPhone must not upgrade a version 2 vault: it would become its
        // only device and can't approve another one until pairing arrives here.
        if self.vault().membership() == riegel_core::Membership::Legacy {
            return Err(RiegelError::SyncFailed {
                message: LEGACY_HERE.into(),
            });
        }
        let key = self.vault().key().clone();
        let result = sync::sync(&self.store, &key);
        let reloaded = self.reload_file();
        let summary = result.map_err(sync_error)?;
        reloaded.map_err(sync_error)?;
        Ok(SyncSummary {
            pulled: summary.pulled,
            pushed: summary.pushed,
        })
    }

    /// The raw local vault key, for keeping it behind Face ID. Secret.
    pub fn vault_key(&self) -> Vec<u8> {
        self.vault().key().to_vec()
    }

    pub fn sync_status(&self) -> SyncStatus {
        let vault = self.vault();
        let c = vault.sync_config();
        let me = vault.device_id();
        SyncStatus {
            configured: c.is_some(),
            device_name: vault
                .devices()
                .iter()
                .find(|d| Some(d.id) == me)
                .map(|d| d.name.clone()),
            epoch: vault.epoch(),
            endpoint: c.map(|c| c.endpoint.clone()),
            region: c.map(|c| c.region.clone()),
            bucket: c.map(|c| c.bucket.clone()),
            prefix: c.map(|c| c.prefix.clone()),
            vault_id: vault.vault_id().to_string(),
        }
    }

    /// Every change of an entry (also a deleted or set-aside one), newest
    /// first, without values.
    pub fn history(&self, entry_id: String) -> Result<Vec<HistoryItem>> {
        let id = Self::parse_id(&entry_id)?;
        let vault = self.vault();
        let me = vault.log_device();
        let items = vault.history(id)?;
        Ok(items
            .iter()
            .enumerate()
            .map(|(i, h)| HistoryItem {
                index: i as u32,
                op_id: riegel_core::log::encode_id(&h.op),
                created: h.created,
                time: h.time,
                device_name: if h.device == me {
                    "This iPhone".into()
                } else if h.device.is_nil() {
                    "Before history".into()
                } else {
                    vault
                        .devices()
                        .iter()
                        .find(|d| d.id == h.device)
                        .map_or_else(|| "Another device".into(), |d| d.name.clone())
                },
                this_device: h.device == me,
                fields: {
                    let mut names: Vec<String> = h.fields.iter().filter(|f| !f.starts_with('_')).cloned().collect();
                    riegel_core::log::display_order(&mut names);
                    names
                }
                .iter()
                .map(|f| HistoryField {
                    name: f.clone(),
                    secret: !riegel_core::log::is_public_field(f),
                    has_value: h
                        .values
                        .0
                        .get(f)
                        .is_some_and(|v| !v.is_null() && v.as_str() != Some("")),
                })
                .collect(),
                concurrent: h.concurrent,
                set_aside: h.set_aside,
                restorable: h.restorable,
            })
            .collect())
    }

    /// The value one field had in the version `op_id`; secret, so only on
    /// an explicit reveal or copy.
    pub fn history_value(&self, entry_id: String, op_id: String, field: String) -> Result<Option<String>> {
        let id = Self::parse_id(&entry_id)?;
        let op = version_id(&op_id)?;
        // That one op, not the whole history.
        let value = self.vault().version_value(id, op, &field)?;
        Ok(value.and_then(|v| match v {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) => Some(s),
            other => Some(other.to_string()),
        }))
    }

    /// Writes the values of the version `op_id` again. A purged entry's
    /// values go into a new entry (`is_new`).
    pub fn restore(&self, entry_id: String, op_id: String) -> Result<RestoreResult> {
        let id = Self::parse_id(&entry_id)?;
        let op = version_id(&op_id)?;
        // Checked against the file that is written (a sync may have changed
        // it): a version gone there is `VersionUnavailable`.
        let mut vault = self.vault();
        let target = self.store.modify(&mut vault, |v| Ok(v.restore(id, op)?))?;
        Ok(RestoreResult {
            entry_id: target.to_string(),
            is_new: target != id,
        })
    }

    /// Deleted entries that can still be restored, newest deletion first.
    pub fn deleted(&self) -> Result<Vec<DeletedEntry>> {
        let now = riegel_core::now_ms() / 1000;
        let mut list: Vec<DeletedEntry> = self
            .vault()
            .deleted()?
            .into_iter()
            .map(|d| DeletedEntry {
                id: d.entry.id.to_string(),
                name: d.entry.name.clone(),
                deleted_at: d.deleted_at,
                days_left: (d.deleted_at + riegel_core::log::PURGE_AFTER_SECS)
                    .saturating_sub(now)
                    .div_ceil(DAY) as u32,
            })
            .collect();
        list.sort_by_key(|d| std::cmp::Reverse(d.deleted_at));
        Ok(list)
    }

    pub fn undelete(&self, entry_id: String) -> Result<()> {
        let id = Self::parse_id(&entry_id)?;
        // Purged or not is decided on the file that is written.
        let mut vault = self.vault();
        self.store.modify(&mut vault, |v| Ok(v.undelete(id)?))?;
        Ok(())
    }

    /// Entries with changes that a sync or a purge removed from the vault
    /// and that this device keeps for 90 days.
    pub fn set_aside(&self) -> Result<Vec<SetAsideEntry>> {
        let vault = self.vault();
        let names = vault.set_aside_entries()?;
        let mut out: Vec<SetAsideEntry> = Vec::new();
        for rec in vault.set_aside() {
            let Ok(op) = riegel_core::log::Op::parse(vault.vault_id(), &rec.op) else {
                continue;
            };
            let expires_at = rec.at + riegel_core::log::PURGE_AFTER_SECS;
            match out.iter_mut().find(|e| e.id == op.body.entry.to_string()) {
                Some(e) => e.expires_at = e.expires_at.min(expires_at),
                None => out.push(SetAsideEntry {
                    id: op.body.entry.to_string(),
                    name: names
                        .iter()
                        .find(|(id, _)| *id == op.body.entry)
                        .map(|(_, n)| n.clone())
                        .unwrap_or_default(),
                    reason: rec.reason.clone(),
                    expires_at,
                }),
            }
        }
        Ok(out)
    }

    /// What the last syncs want to tell, oldest first, until acknowledged
    /// with [`Session::acknowledge_notice`].
    pub fn notices(&self) -> Vec<Notice> {
        self.vault()
            .notices()
            .iter()
            .map(|stored| {
                let text = stored.text.clone();
                let kind = if text.contains("set aside") {
                    NoticeKind::SetAside
                } else if text.contains("restored") {
                    NoticeKind::Restored
                } else {
                    NoticeKind::Other
                };
                // The CLI hint means nothing in the apps.
                let mut text = text.replace(" (`riegel sync status` lists them)", "");
                if let Some(first) = text.get(..1) {
                    text = first.to_uppercase() + &text[1..];
                }
                Notice {
                    id: stored.id.to_string(),
                    text,
                    kind,
                }
            })
            .collect()
    }

    /// Removes one notice (the one shown). False: it was already dismissed
    /// (or the id is unknown), which is not an error.
    pub fn acknowledge_notice(&self, id: String) -> Result<bool> {
        let Ok(id) = id.parse::<Uuid>() else { return Ok(false) };
        // Decided on the file that is written, whatever memory holds.
        let mut vault = self.vault();
        Ok(self.store.modify(&mut vault, |v| Ok(v.remove_notice(id)))?)
    }

    /// What the AutoFill extension registers with the system, for every
    /// entry: no secrets.
    pub fn autofill_identities(&self) -> Vec<AutofillIdentity> {
        let vault = self.vault();
        vault
            .entries()
            .iter()
            .map(|e| {
                let has_password =
                    !e.password.is_empty() && vault.agent_access(e.id) != riegel_core::AgentAccess::ProxyOnly;
                AutofillIdentity {
                    entry_id: e.id.to_string(),
                    host: e
                        .host()
                        .filter(|_| has_password && e.match_mode != MatchMode::Unsupported),
                    username: e.username.clone(),
                    has_password,
                    // Keys are not decoded for this (thousands of passkeys).
                    passkey: e.passkey_public().map(|p| PasskeyIdentity {
                        rp_id: p.rp_id,
                        user_name: p.user_name,
                        credential_id: p.credential_id,
                        user_handle: p.user_handle,
                    }),
                }
            })
            .collect()
    }

    /// Ids of the entries with a password that belong to
    /// `service_identifier`, same-host matches first: what the AutoFill list
    /// shows before its search.
    pub fn matching_entries(&self, service_identifier: String) -> Vec<String> {
        self.vault()
            .matching(&service_identifier)
            .into_iter()
            .filter(|e| !e.password.is_empty())
            .map(|e| e.id.to_string())
            .collect()
    }

    /// Username and password of the entry, if it still belongs to
    /// `service_identifier` (a URL or a domain, as the system passes it).
    pub fn password_for_autofill(&self, entry_id: String, service_identifier: String) -> Result<PasswordCredential> {
        let id = Self::parse_id(&entry_id)?;
        let vault = self.vault();
        let e = vault.get(id)?;
        if vault.agent_access(id) == riegel_core::AgentAccess::ProxyOnly
            || e.password.is_empty()
            || !e.matches_url(&service_identifier)
        {
            return Err(not_for_this_site());
        }
        Ok(PasswordCredential {
            username: e.username.clone(),
            password: e.password.clone(),
        })
    }

    /// Signs in with the entry's passkey; `client_data_hash` comes from the
    /// system. Refused unless the passkey belongs to `rp_id`.
    pub fn passkey_assertion(
        &self,
        entry_id: String,
        rp_id: String,
        client_data_hash: Vec<u8>,
        user_verified: bool,
    ) -> Result<PasskeyAssertion> {
        let id = Self::parse_id(&entry_id)?;
        check_hash(&client_data_hash)?;
        let vault = self.vault();
        let e = vault.get(id)?;
        e.passkey_public()
            .filter(|p| p.rp_id == rp_id)
            .ok_or_else(not_for_this_site)?;
        // Listed without decoding the key: one that doesn't decode is refused only now.
        let p = e.usable_passkey().ok_or_else(|| RiegelError::Other {
            message: "This passkey can't be used: its stored key is damaged.".into(),
        })?;
        let a = passkey::assertion(&p, &client_data_hash, user_verified);
        Ok(PasskeyAssertion {
            credential_id: a.credential_id,
            user_handle: a.user_handle,
            authenticator_data: a.authenticator_data,
            signature: a.signature,
        })
    }

    /// Creates a passkey and saves it on the one entry for that site and
    /// username without a passkey, else in a new entry. Refused when the site
    /// accepts no ES256 key ([`RiegelError::InvalidInput`]) or a credential
    /// in `exclude` is already here ([`RiegelError::AlreadyExists`]). Sync
    /// afterwards.
    #[allow(clippy::too_many_arguments)]
    pub fn passkey_register(
        &self,
        rp_id: String,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        client_data_hash: Vec<u8>,
        user_verified: bool,
        exclude: Vec<Vec<u8>>,
        supported_algorithms: Vec<i64>,
    ) -> Result<PasskeyRegistration> {
        check_hash(&client_data_hash)?;
        let alg = passkey::Algorithm::choose(&supported_algorithms)
            .ok_or_else(|| invalid("This site accepts no kind of passkey that Riegel can create."))?;
        let created = Passkey::create(alg, &rp_id, &user_handle, &user_name, &user_display_name, now_secs());
        let mut vault = self.vault();
        // Decided on the file that is written, whatever memory holds.
        let entry = self.store.modify(&mut vault, |v| {
            if v.has_excluded(&rp_id, &exclude) {
                return Ok(None);
            }
            let target = v.suggest_entry_for_passkey(&rp_id, &user_name);
            Ok(Some(v.save_passkey(&created, target)?))
        })?;
        let entry = entry.ok_or_else(|| RiegelError::AlreadyExists {
            message: "Riegel already has a passkey for this account on this site.".into(),
        })?;
        let r = passkey::registration(&created, &client_data_hash, user_verified);
        Ok(PasskeyRegistration {
            entry_id: entry.to_string(),
            credential_id: r.credential_id,
            attestation_object: r.attestation_object,
        })
    }

    /// Removes the entry's passkey (it stays in the history). Sync afterwards.
    pub fn remove_passkey(&self, entry_id: String) -> Result<()> {
        let id = Self::parse_id(&entry_id)?;
        let mut vault = self.vault();
        self.store.modify(&mut vault, |v| Ok(v.remove_passkey(id)?))?;
        Ok(())
    }

    /// The vault's devices, oldest first; removed ones included (marked).
    pub fn devices(&self) -> Vec<DeviceInfo> {
        let vault = self.vault();
        let me = vault.device_id();
        let mut list: Vec<DeviceInfo> = vault
            .devices()
            .iter()
            .map(|d| DeviceInfo {
                id: d.id.to_string(),
                name: d.name.clone(),
                added_at_ms: d.added_at,
                is_this_device: Some(d.id) == me,
                is_recovery_kit: d.is_recovery_kit(),
                removed: d.is_removed(),
                post_quantum: d.is_post_quantum(),
            })
            .collect();
        list.sort_by_key(|d| d.added_at_ms);
        list
    }
}

fn not_for_this_site() -> RiegelError {
    RiegelError::Refused {
        message: "This entry is not for this website.".into(),
    }
}

/// A SHA-256 hash, as the system passes it.
fn check_hash(client_data_hash: &[u8]) -> Result<()> {
    if client_data_hash.len() != 32 {
        return Err(invalid("The request has no valid client data hash."));
    }
    Ok(())
}

/// One entry as the AutoFill extension registers it with the system.
#[derive(uniffi::Record)]
pub struct AutofillIdentity {
    pub entry_id: String,
    /// The website's host, for passwords; `None` without a website or a password.
    pub host: Option<String>,
    pub username: String,
    /// Whether it can fill a password at all (the AutoFill search offers
    /// only these).
    pub has_password: bool,
    /// A passkey this version can use.
    pub passkey: Option<PasskeyIdentity>,
}

#[derive(uniffi::Record)]
pub struct PasskeyIdentity {
    pub rp_id: String,
    pub user_name: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct PasswordCredential {
    pub username: String,
    pub password: String,
}

#[derive(uniffi::Record)]
pub struct PasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// ASN.1 DER ECDSA signature.
    pub signature: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct PasskeyRegistration {
    pub entry_id: String,
    pub credential_id: Vec<u8>,
    /// CBOR, attestation "none".
    pub attestation_object: Vec<u8>,
}

/// One changed field of a history item.
#[derive(uniffi::Record)]
pub struct HistoryField {
    pub name: String,
    /// Anything but name, website, username and matching (notes and fields
    /// a newer build added included): hidden until revealed.
    pub secret: bool,
    /// The version set a value (not empty, not removed): copy and reveal
    /// only then.
    pub has_value: bool,
}

/// One change of an entry, newest first. No values: see
/// [`Session::history_value`].
#[derive(uniffi::Record)]
pub struct HistoryItem {
    /// Position in this list: for display and test identifiers only.
    pub index: u32,
    /// The version's stable id: what value lookups and restore take.
    pub op_id: String,
    /// This change created the entry.
    pub created: bool,
    /// Unix seconds.
    pub time: u64,
    pub device_name: String,
    pub this_device: bool,
    pub fields: Vec<HistoryField>,
    /// Lost to an edit made at the same time on another device.
    pub concurrent: bool,
    /// Held only on this device (a sync or a purge removed it).
    pub set_aside: bool,
    /// "Restore this version" gives a readable entry.
    pub restorable: bool,
}

#[derive(uniffi::Record)]
pub struct RestoreResult {
    pub entry_id: String,
    /// The original entry was purged; the values went into a new entry.
    pub is_new: bool,
}

#[derive(uniffi::Record)]
pub struct DeletedEntry {
    pub id: String,
    pub name: String,
    /// Unix seconds.
    pub deleted_at: u64,
    /// Until it is purged for good (this device's clock).
    pub days_left: u32,
}

#[derive(uniffi::Record)]
pub struct SetAsideEntry {
    pub id: String,
    pub name: String,
    pub reason: String,
    /// Unix seconds when this device discards it.
    pub expires_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, uniffi::Enum)]
pub enum NoticeKind {
    /// A synced copy that had lost changes was repaired.
    Restored,
    /// Changes were set aside (see [`Session::set_aside`]).
    SetAside,
    Other,
}

#[derive(uniffi::Record)]
pub struct Notice {
    /// What [`Session::acknowledge_notice`] takes.
    pub id: String,
    pub text: String,
    pub kind: NoticeKind,
}

fn version_id(op_id: &str) -> Result<riegel_core::log::OpId> {
    riegel_core::log::decode_id(op_id).ok_or_else(version_gone)
}

fn version_gone() -> RiegelError {
    RiegelError::VersionUnavailable {
        message: "This version is no longer available.".into(),
    }
}

const DAY: u64 = 24 * 60 * 60;

/// One device of the synced vault, for the read-only list.
#[derive(uniffi::Record)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    /// Unix milliseconds.
    pub added_at_ms: u64,
    pub is_this_device: bool,
    pub is_recovery_kit: bool,
    pub removed: bool,
    /// False for a P-256 key: a device switches on its next sync with a
    /// current version, a recovery kit only by being made again.
    pub post_quantum: bool,
}

#[cfg(test)]
mod tests;
