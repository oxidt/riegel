//! Vault format and logic for Riegel. No IO beyond reading/writing the vault
//! file, no platform code, no UI.
//!
//! A random 32-byte local key encrypts the vault file (AES-256-GCM via
//! `oxidt-crypto`); it never leaves the device and is stored wrapped by a key
//! derived from the master password (Argon2id). Biometric unlock stores the
//! raw local key in the OS keystore and hands it back via
//! [`Vault::unlock_with_key`]. Sync uses separate, shared sync keys and
//! per-device HPKE keys: see `docs/sync-protocol.md`.

mod devices;
mod entry;
mod generator;
pub mod kem;
pub mod log;
mod migration;
mod otp;
pub mod pairing;
pub mod passkey;
mod proxy;
mod sync;
mod unknown;
mod vault;

pub use devices::{Device, KIND_RECOVERY_KIT};
pub use entry::{Entry, EntryInput, MatchMode};
pub use generator::generate_password;
pub use migration::LoginImport;
pub use otp::{Code, Otp};
pub use proxy::{BrokerRequest, HttpPolicy, Preset};
pub use sync::SyncConfig;
pub use unknown::UnknownFields;
pub use vault::{
    AgentAccess, Anchor, KEY_LENGTH, KdfParams, Link, Membership, Notice, Opened, Payload, PendingOffer,
    REMOTE_VERSION, Rejected, RemoteFile, Tombstone, Vault, VaultFile, VaultKey, VaultLock, new_key, now_ms, open_key,
    same_file, seal_key, side_file, valid_github_repository,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong master password or corrupted vault")]
    Unlock,
    #[error("unsupported vault version {0}")]
    Version(u32),
    #[error("entry not found")]
    NotFound,
    #[error("{0}")]
    AgentAccess(&'static str),
    #[error("master password must not be empty")]
    EmptyPassword,
    #[error("vault file rejected: {0}")]
    InvalidFile(String),
    #[error("not a valid one-time code secret: {0}")]
    Otp(String),
    #[error("the encrypted data is malformed")]
    Malformed,
    #[error("belongs to a different vault")]
    VaultMismatch,
    #[error("not a valid pairing offer or recovery kit")]
    JoinString,
    #[error(transparent)]
    Remote(#[from] Rejected),
    #[error("this vault is not synced as a device of its own — set up sync or pair this device")]
    NotSynced,
    #[error("the device {0:?} uses a key this version of Riegel can't use — update Riegel")]
    UnsupportedDevice(String),
    #[error("the device asking to join runs an older version of Riegel: update it, then pair again")]
    OutdatedJoiner,
    #[error("invalid sync settings: {0}")]
    SyncConfig(&'static str),
    #[error("the field {0:?} of this entry has been changed too often to change again; recreate the entry")]
    RevLimit(String),
    #[error(
        "that change has no values to restore here (a deletion or purge, or the entry is deleted — undelete it first)"
    )]
    NothingToRestore,
    #[error("that version is no longer in the history")]
    NoSuchVersion,
    #[error("this entry was deleted for good and can't come back")]
    Purged,
    #[error("the vault would grow past the 16 MiB size limit")]
    TooLarge,
    #[error("key derivation failed: {0}")]
    Kdf(String),
    #[error(transparent)]
    Crypto(#[from] crypto::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
