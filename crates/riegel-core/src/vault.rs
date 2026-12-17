use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::devices::{self, Device};
use crate::kem::{self, KemSecret};
use crate::log::{self, Op, OpId, OpText};
use crate::sync::SyncConfig;
use crate::{Entry, EntryInput, Error, HttpPolicy, MatchMode, Preset, Result, UnknownFields};

pub use crypto::encryption::KEY_LENGTH;
use crypto::encryption::{NONCE_LENGTH, TAG_LENGTH};

mod remote;
pub use remote::{Anchor, Opened, REMOTE_VERSION, Rejected, RemoteFile};

/// Version 1 files hold a bare entry array under `V1_DATA_AAD`, version 2
/// files the payload under `V2_DATA_AAD`; both are read and migrated, never
/// written. Version 3 adds the device keys and the sync key history.
const VERSION: u32 = 4;
// Key wrapping hasn't changed since v1, and a v1 vault unlocked with a
// biometric key can't re-wrap without the master password, so this AAD stays.
const KEY_AAD: &[u8] = b"pw-rs:v1:vault-key";
const V1_DATA_AAD: &[u8] = b"pw-rs:v1:entries";
const V2_DATA_AAD: &[u8] = b"riegel:v2:payload";
const V3_DATA_AAD: &[u8] = b"riegel:v3:payload";
const DATA_AAD: &[u8] = b"riegel:v4:payload";
const DEVICE_AAD: &[u8] = b"pw-rs:v1:device-key";
/// Prefix of unknown payload fields that are never uploaded (see [`Payload`]).
const LOCAL_ONLY: &str = "local_";
/// Vault files are small; anything bigger is not ours. Saving checks it too,
/// so a merge can't produce a file that no longer loads.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// A raw 256-bit key: the local vault key, or a sync key. Zeroized on drop.
pub type VaultKey = Zeroizing<[u8; KEY_LENGTH]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentAccess {
    Off,
    ProxyOnly,
    Environment,
}

/// Only two literal path components are allowed in the GitHub request.
pub fn valid_github_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    (1..=39).contains(&owner.len())
        && owner.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && (1..=100).contains(&name.len())
        && !matches!(name, "." | "..")
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KdfParams {
    /// base64 salt
    pub salt: String,
    /// memory in KiB
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Argon2id with 64 MiB, 3 passes, fresh random salt.
    pub fn new() -> Self {
        Self::with_costs(64 * 1024, 3, 1)
    }

    pub fn with_costs(m_cost: u32, t_cost: u32, p_cost: u32) -> Self {
        Self {
            salt: B64.encode(crypto::encryption::generate_key()),
            m_cost,
            t_cost,
            p_cost,
        }
    }

    /// Bounds the costs a vault file may demand, so a tampered file can't
    /// exhaust memory or CPU before the password is even checked.
    fn validate(&self) -> Result<()> {
        let salt_len = B64.decode(&self.salt).map(|s| s.len()).unwrap_or(0);
        let ok = (16..=64).contains(&salt_len)
            && (8..=1024 * 1024).contains(&self.m_cost) // up to 1 GiB
            && (1..=16).contains(&self.t_cost)
            && (1..=8).contains(&self.p_cost);
        if ok {
            Ok(())
        } else {
            Err(Error::InvalidFile("KDF parameters out of range".into()))
        }
    }

    fn derive(&self, password: &str) -> Result<VaultKey> {
        self.validate()?;
        let params = argon2::Params::new(self.m_cost, self.t_cost, self.p_cost, Some(KEY_LENGTH))
            .map_err(|e| Error::Kdf(e.to_string()))?;
        let salt = B64.decode(&self.salt).map_err(|e| Error::Kdf(e.to_string()))?;
        let mut out = Zeroizing::new([0u8; KEY_LENGTH]);
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, out.as_mut())
            .map_err(|e| Error::Kdf(e.to_string()))?;
        Ok(out)
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::new()
    }
}

/// On-disk representation. Everything sensitive is encrypted.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub kdf: KdfParams,
    /// The local key encrypted with the password-derived key.
    pub wrapped_key: String,
    /// The payload as JSON, encrypted with the local key.
    pub data: String,
}

impl VaultFile {
    pub fn load(path: &Path) -> Result<Self> {
        if std::fs::metadata(path)?.len() > MAX_FILE_BYTES {
            return Err(Error::InvalidFile("file too large".into()));
        }
        let file: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if !(1..=VERSION).contains(&file.version) {
            return Err(Error::Version(file.version));
        }
        file.kdf.validate()?;
        Ok(file)
    }

    /// Writes atomically and durably: a fresh exclusive temp file (0600 on
    /// unix) in the same directory, fsync, rename over `path`, fsync the
    /// directory. Hold [`VaultFile::lock`] around load → modify → save.
    /// A symlink is written through, never replaced (see [`resolved`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let path = &resolved(path);
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let json = serde_json::to_vec_pretty(self)?;
        if json.len() as u64 > MAX_FILE_BYTES {
            return Err(Error::TooLarge);
        }
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&json)?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }

    /// Exclusive cross-process lock for a read-modify-write of the vault at
    /// `path`, released when the returned guard is dropped. The lock file is
    /// `vault.lock` for `vault.json` (see [`side_file`]).
    pub fn lock(path: &Path) -> Result<VaultLock> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(side_file(path, "lock"))?;
        file.lock()?;
        Ok(VaultLock(file))
    }
}

/// The file next to the vault with extension `ext` (`vault.json` →
/// `vault.lock`), as every earlier build named lock files, so old and new
/// processes still lock the same file. Only when that name is the vault
/// itself (a vault named `x.lock`, or `x.LOCK` on a case-insensitive file
/// system) is `.<ext>` appended instead. Next to the real file when `path`
/// is a symlink (see [`resolved`]), so every process locks the same file
/// whichever name it uses.
pub fn side_file(path: &Path, ext: &str) -> std::path::PathBuf {
    let path = &resolved(path);
    let legacy = path.with_extension(ext);
    if !same_file(&legacy, path) {
        return legacy;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(ext);
    name.into()
}

/// The file a vault path stands for: a symlink (e.g. a vault registered
/// through one) resolved to its target, so that the lock files sit next to
/// the target and a save writes it instead of replacing the link. Any other
/// path, and one that doesn't exist yet or dangles, as it is.
fn resolved(path: &Path) -> PathBuf {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => path.canonicalize().unwrap_or_else(|_| path.to_owned()),
        _ => path.to_owned(),
    }
}

/// Whether `a` and `b` name one file, existing or not: equal, or equal but
/// for ASCII case on a case-insensitive file system.
pub fn same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if !a.as_os_str().eq_ignore_ascii_case(b.as_os_str()) {
        return false;
    }
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => same_inode(&x, &y),
        // One exists and the other doesn't: two names here.
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => false,
        (Err(_), Err(_)) => case_insensitive_dir(a.parent().unwrap_or(Path::new("."))),
    }
}

#[cfg(unix)]
fn same_inode(x: &std::fs::Metadata, y: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (x.dev(), x.ino()) == (y.dev(), y.ino())
}

#[cfg(not(unix))]
fn same_inode(_: &std::fs::Metadata, _: &std::fs::Metadata) -> bool {
    // Both names exist and differ only by case: on Windows that is one file.
    true
}

/// Whether `dir` ignores case in file names, found with a throwaway file.
/// When it can't be told (no such directory, read-only), assumes it does:
/// the safe side, a lock file that is never the vault.
fn case_insensitive_dir(dir: &Path) -> bool {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let Ok(probe) = tempfile::Builder::new().prefix("riegel-case-probe-").tempfile_in(dir) else {
        return true;
    };
    let name = probe.path().file_name().map(|n| n.to_string_lossy().to_uppercase());
    name.is_some_and(|n| dir.join(n).exists())
}

/// Guard returned by [`VaultFile::lock`].
pub struct VaultLock(#[allow(dead_code)] std::fs::File);

/// A deleted entry, kept so sync can tell "deleted here" from "new there".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub id: Uuid,
    /// Unix milliseconds.
    pub deleted_at: u64,
}

/// The encrypted content of a vault file, and (without the local-only
/// fields) of its remote copy. An id is in `entries` or in `tombstones`,
/// never both.
///
/// Shared (uploaded): entries, tombstones, the device list and the sync key
/// history. Local only: the sync settings, this device's membership (its
/// private key and verified epoch) and the keys of a not yet upgraded
/// version 2 sync.
///
/// Unknown top-level fields from a newer build are kept and synced, except
/// those named `local_*`: a newer build that adds a field which must never
/// leave the device names it that way, so older builds don't upload it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Payload {
    vault_id: Uuid,
    /// Format 4: derived from `ops`, never written. Format 3 and older:
    /// read once and converted (Migration).
    #[serde(default, skip_serializing)]
    entries: Vec<log::LegacyEntry>,
    #[serde(default, skip_serializing)]
    tombstones: Vec<Tombstone>,
    /// The change log: each op as the exact text its writer produced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ops: Vec<OpText>,
    /// Set by a repair to the epoch it replaced; cleared by a rotation (A4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repaired_from: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    devices: Vec<Device>,
    /// Every sync key up to the verified epoch, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sync_keys: Vec<EpochKey>,
    #[serde(default)]
    sync: Option<SyncConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<Member>,
    /// The shared keys of a version 2 sync (current, then the one before an
    /// unfinished rotation), until this device upgrades it or re-pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    legacy_keys: Vec<EncodedKey>,
    /// The identity a version 2 upgrade is about to upload, saved before
    /// the upload so that its own wrap can always be opened again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_upgrade: Option<PendingUpgrade>,
    /// The post-quantum identity a re-key of this device's P-256 key is
    /// about to upload, saved before the upload (see [`Vault::prepare_rekey`]).
    /// A `local_*` name, so a build that doesn't know it never uploads it.
    #[serde(rename = "local_pending_rekey", default, skip_serializing_if = "Option::is_none")]
    pending_rekey: Option<PendingRekey>,
    /// Pairing offers made on this device whose objects may still be in
    /// the bucket, until a sync after their expiry deleted them.
    #[serde(rename = "local_pending_offers", default, skip_serializing_if = "Vec::is_empty")]
    pending_offers: Vec<PendingOffer>,
    /// Version 2 only: read into `legacy_keys`, never written.
    #[serde(default, skip_serializing)]
    previous_key: Option<EncodedKey>,
    /// Local only: this vault's device id (also before and after sync).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<Uuid>,
    /// Local only: ids (base64) of own ops (written, re-issued or converted
    /// here) not yet in an accepted copy or a confirmed upload. Every other
    /// op in the log counts as synced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending: Vec<String>,
    /// Local only: ops a sync removed from the log (H6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) set_aside: Vec<SetAside>,
    /// Local only: what the next sync report says once. Plain strings, as
    /// every format 4 build reads them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    notices: Vec<String>,
    /// Local only: an id per notice (same order), each bound to its
    /// notice's text by a hash. A `local_*` name, so a build that doesn't
    /// know it keeps it in `unknown` and never uploads it; where such a
    /// build changed the notices, an entry no longer matches and the id is
    /// derived again (see [`Vault::notices`]).
    #[serde(rename = "local_notice_ids", default, skip_serializing_if = "Vec::is_empty")]
    notice_ids: Vec<NoticeId>,
    /// Local only: other vaults on this device that open with this one in
    /// the desktop app (see [`Link`]). A `local_*` name, so a build that
    /// doesn't know it keeps it and never uploads it. Kept as written and
    /// read record by record (see [`Links`]).
    #[serde(rename = "local_links", default, skip_serializing_if = "Links::is_empty")]
    links: Links,
    /// Local only: vaults the user keeps out of All Vaults (skipped or
    /// unlinked), as `{"path": …}` records read like `links`.
    #[serde(rename = "local_kept_apart", default, skip_serializing_if = "Links::is_empty")]
    kept_apart: Links,
    /// Entries eligible for `riegel run` on this device. Never shared or restored from history.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    local_agent_access: BTreeSet<Uuid>,
    /// Proxy-only entries. None blocks raw reads while no repository is bound.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    local_github_issues: BTreeMap<Uuid, Option<String>>,
    /// HTTP entries also keep the existing unbound Proxy only marker, so
    /// previous builds still refuse raw reads of these passwords.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    local_http_get: BTreeMap<Uuid, HttpPolicy>,
    /// Older readers can still load the first endpoint. Additional endpoints
    /// are usable only alongside that entry's original host and token.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    local_http_extra: BTreeMap<Uuid, Vec<HttpPolicy>>,
    /// Local only: 4 once a format 4 copy was accepted.
    #[serde(default)]
    format_seen: u32,
    #[serde(flatten)]
    unknown: UnknownFields,
}

/// A base64 key (a 256-bit key, or a 32-byte private scalar).
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
struct EncodedKey(String);

impl EncodedKey {
    fn new(key: &[u8; KEY_LENGTH]) -> Self {
        Self(crypto::encryption::encode_key(key))
    }

    fn decode(&self) -> Option<VaultKey> {
        decode_key(&self.0)
    }
}

/// One sync key of the history.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct EpochKey {
    epoch: u64,
    key: EncodedKey,
}

/// Something a sync wants the user to know, with its own id, so
/// acknowledging one never removes an identical later one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: Uuid,
    pub text: String,
}

impl std::fmt::Display for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// A stored notice id and the hash of the text it was given to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NoticeId {
    id: Uuid,
    hash: String,
}

fn notice_hash(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"riegel notice text v1");
    h.update(text.as_bytes());
    h.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// An op a sync removed from the log, kept locally (H6).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SetAside {
    pub op: OpText,
    pub reason: String,
    /// Unix seconds when it was set aside (this device's clock).
    pub at: u64,
}

/// A pairing offer made here: only its id and expiry, the object names
/// follow from the id (see `pairing::objects`). Local only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOffer {
    pub id: Uuid,
    /// Unix seconds.
    pub expires_at: u64,
    /// Which of its objects (request, response) a cleanup already deleted,
    /// so a slow bucket makes progress across syncs.
    #[serde(default, skip_serializing_if = "no_deletes")]
    pub deleted: [bool; 2],
}

fn no_deletes(d: &[bool; 2]) -> bool {
    *d == [false, false]
}

/// Another vault file on this device and its local key, held by the vault
/// that links it. Only the desktop app follows links, one level deep.
/// Local only: local keys are per device.
#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    pub path: PathBuf,
    key: EncodedKey,
}

/// The `local_links` (or `local_kept_apart`) value as written. A record this
/// build can't read (a newer shape, a damaged one, a key of the wrong
/// length) never fails the vault: it is left out of [`Vault::links`] and
/// never opened, but kept on save, like any unknown field. Wiped on drop:
/// it holds keys.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
struct Links(serde_json::Value);

impl Links {
    fn is_empty(&self) -> bool {
        match &self.0 {
            serde_json::Value::Null => true,
            serde_json::Value::Array(a) => a.is_empty(),
            _ => false,
        }
    }

    fn records(&self) -> &[serde_json::Value] {
        self.0.as_array().map_or(&[], Vec::as_slice)
    }

    /// The records that read as a link with a usable key.
    fn read(&self) -> Vec<Link> {
        self.records()
            .iter()
            .filter_map(|r| Link::deserialize(r).ok())
            .filter(|l| l.key.decode().is_some())
            .collect()
    }

    /// The paths the records name.
    fn paths(&self) -> Vec<PathBuf> {
        self.records()
            .iter()
            .filter_map(|r| r.get("path")?.as_str().map(PathBuf::from))
            .collect()
    }

    /// Removes every record naming `path`; whether there was one.
    fn remove(&mut self, path: &Path) -> bool {
        let serde_json::Value::Array(records) = &mut self.0 else {
            return false;
        };
        let before = records.len();
        let mut removed = Vec::new();
        for r in std::mem::take(records) {
            if r.get("path")
                .and_then(|p| p.as_str())
                .is_some_and(|p| Path::new(p) == path)
            {
                removed.push(r);
            } else {
                records.push(r);
            }
        }
        removed.iter_mut().for_each(crate::unknown::wipe);
        records.len() != before
    }

    fn push(&mut self, record: serde_json::Value) {
        match &mut self.0 {
            serde_json::Value::Array(records) => records.push(record),
            // Not a list: nothing in it could be read as a link.
            other => {
                crate::unknown::wipe(other);
                *other = serde_json::Value::Array(vec![record]);
            }
        }
    }
}

impl Drop for Links {
    fn drop(&mut self) {
        crate::unknown::wipe(&mut self.0);
    }
}

/// See [`Payload::pending_upgrade`]. Local only.
#[derive(Clone, Serialize, Deserialize)]
struct PendingUpgrade {
    device: Device,
    secret: EncodedKey,
    key: EncodedKey,
}

/// See [`Payload::pending_rekey`]. Local only.
#[derive(Clone, Serialize, Deserialize)]
struct PendingRekey {
    device: Device,
    secret: EncodedKey,
}

/// This device as a member of the synced vault. Local only.
#[derive(Clone, Serialize, Deserialize)]
struct Member {
    device_id: Uuid,
    /// The device's private key.
    secret: EncodedKey,
    /// The highest epoch this device verified; its key is the current one.
    epoch: u64,
    /// False only between `sync init` and its first upload: until then a
    /// missing synced copy is created, never afterwards.
    #[serde(default = "yes")]
    confirmed: bool,
}

fn yes() -> bool {
    true
}

/// Where a vault stands with sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// No sync settings.
    Off,
    /// Synced with a version 2 shared key, not upgraded yet.
    Legacy,
    /// A device of the synced vault, at its verified epoch.
    Member { device_id: Uuid, epoch: u64 },
}

impl Payload {
    fn new(entries: Vec<log::LegacyEntry>) -> Self {
        Self {
            vault_id: Uuid::new_v4(),
            entries,
            tombstones: Vec::new(),
            ops: Vec::new(),
            repaired_from: None,
            devices: Vec::new(),
            sync_keys: Vec::new(),
            sync: None,
            member: None,
            legacy_keys: Vec::new(),
            pending_upgrade: None,
            pending_rekey: None,
            pending_offers: Vec::new(),
            previous_key: None,
            device: None,
            pending: Vec::new(),
            set_aside: Vec::new(),
            notices: Vec::new(),
            notice_ids: Vec::new(),
            links: Links::default(),
            kept_apart: Links::default(),
            local_agent_access: BTreeSet::new(),
            local_github_issues: BTreeMap::new(),
            local_http_get: BTreeMap::new(),
            local_http_extra: BTreeMap::new(),
            format_seen: 0,
            unknown: UnknownFields::default(),
        }
    }

    pub fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    #[cfg(test)]
    pub(crate) fn ops_parsed(&self) -> Result<Vec<Op>> {
        parse_ops(self.vault_id, &self.ops)
    }

    /// The entries this copy shows (S2), or a format 3 copy's entries.
    pub fn entries(&self) -> Vec<Entry> {
        match remote_ops(self.vault_id, self) {
            Ok(ops) => log::state(&ops).0,
            Err(_) => Vec::new(),
        }
    }

    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// Unknown top-level fields that sync, in key order.
    fn shared_unknown(&self) -> impl Iterator<Item = (&String, &serde_json::Value)> {
        self.unknown.0.iter().filter(|(k, _)| !k.starts_with(LOCAL_ONLY))
    }

    /// The copy to upload: built field by field, so nothing local-only is
    /// copied (and then dropped unwiped) on the way. Keys up to `epoch`.
    fn shared(&self, epoch: u64) -> Self {
        Self {
            vault_id: self.vault_id,
            entries: Vec::new(),
            tombstones: Vec::new(),
            ops: self.ops.clone(),
            repaired_from: self.repaired_from,
            devices: self.devices.clone(),
            sync_keys: self.sync_keys.iter().filter(|k| k.epoch <= epoch).cloned().collect(),
            sync: None,
            member: None,
            legacy_keys: Vec::new(),
            pending_upgrade: None,
            pending_rekey: None,
            pending_offers: Vec::new(),
            previous_key: None,
            device: None,
            pending: Vec::new(),
            set_aside: Vec::new(),
            notices: Vec::new(),
            notice_ids: Vec::new(),
            links: Links::default(),
            kept_apart: Links::default(),
            local_agent_access: BTreeSet::new(),
            local_github_issues: BTreeMap::new(),
            local_http_get: BTreeMap::new(),
            local_http_extra: BTreeMap::new(),
            format_seen: 0,
            unknown: UnknownFields(self.shared_unknown().map(|(k, v)| (k.clone(), v.clone())).collect()),
        }
    }
}

/// An unlocked vault.
#[derive(Clone)]
pub struct Vault {
    kdf: KdfParams,
    wrapped_key: String,
    /// The local key: encrypts this device's vault file, never leaves it.
    key: VaultKey,
    payload: Payload,
    /// Derived from the log (S2); recomputed after every change.
    entries: Vec<Entry>,
}

impl Vault {
    pub fn create(password: &str, kdf: KdfParams) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        let key = Zeroizing::new(crypto::encryption::generate_key());
        let wrapped_key = wrap_key(&key, password, &kdf)?;
        let mut payload = Payload::new(Vec::new());
        payload.device = Some(Uuid::new_v4());
        // Made by this build: a format 3 copy of it can only be an old object.
        payload.format_seen = REMOTE_VERSION;
        Ok(Self {
            kdf,
            wrapped_key,
            key,
            payload,
            entries: Vec::new(),
        })
    }

    /// A new local vault for a device that joins sync (paired or recovered):
    /// the verified remote content, `sync` and this device's membership
    /// (`device_id`, `secret`) at the remote copy's epoch, under a fresh
    /// local key wrapped with this device's own master password.
    pub fn from_remote(
        opened: &Opened,
        sync: SyncConfig,
        device_id: Uuid,
        secret: &KemSecret,
        password: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        let mut vault = Self::create(password, kdf)?;
        // Converted before `shared()`, which keeps only format 4 content.
        let ops = remote_ops(opened.payload.vault_id, &opened.payload)?;
        let mut payload = opened.payload.shared(opened.epoch);
        payload.sync = Some(sync);
        payload.member = Some(Member {
            device_id,
            secret: EncodedKey::new(secret),
            epoch: opened.epoch,
            confirmed: true,
        });
        payload.device = Some(device_id);
        payload.format_seen = opened.version;
        vault.payload = payload;
        vault.set_log(ops, BTreeSet::new());
        Ok(vault)
    }

    pub fn unlock_with_password(file: &VaultFile, password: &str) -> Result<Self> {
        let key = open(&file.wrapped_key, &*file.kdf.derive(password)?, KEY_AAD)?;
        Self::unlock_with_key(file, key)
    }

    /// Unlock with a local key obtained elsewhere (e.g. Touch ID keystore).
    pub fn unlock_with_key(file: &VaultFile, key: VaultKey) -> Result<Self> {
        let aad = match file.version {
            1 => V1_DATA_AAD,
            2 => V2_DATA_AAD,
            3 => V3_DATA_AAD,
            _ => DATA_AAD,
        };
        let json = Zeroizing::new(
            crypto::encryption::decrypt_secret_with_aad(&file.data, &key, aad).map_err(|_| Error::Unlock)?,
        );
        let payload = match file.version {
            // Migrated in memory; written as the current version on the next save.
            1 => Payload::new(serde_json::from_str(&json)?),
            2 => {
                let mut p: Payload = serde_json::from_str(&json)?;
                // A version 2 vault's key is shared with the other devices:
                // it stays this device's local key and is remembered as the
                // key of the version 2 sync until that is upgraded.
                if p.sync.is_some() {
                    p.legacy_keys.push(EncodedKey::new(&key));
                    p.legacy_keys.extend(p.previous_key.take());
                }
                p.previous_key = None;
                p
            }
            3 | VERSION => serde_json::from_str(&json)?,
            v => return Err(Error::Version(v)),
        };
        // Wiped and freed before the entries are derived: lowers the peak
        // (the iPhone's AutoFill extension has little memory).
        drop(json);
        let mut vault = Self {
            kdf: file.kdf.clone(),
            wrapped_key: file.wrapped_key.clone(),
            key,
            payload,
            entries: Vec::new(),
        };
        if file.version < VERSION {
            // Migration: entries and tombstones become own ops of this device.
            let id = vault
                .payload
                .member
                .as_ref()
                .map(|m| m.device_id)
                .unwrap_or_else(Uuid::new_v4);
            vault.payload.device.get_or_insert(id);
            let vault_id = vault.payload.vault_id;
            let mut ops = vault.parsed()?;
            let converted = Self::converted(vault_id, &mut vault.payload)?;
            // Converted ops are pending (own) on the device that converted them.
            let mut pending = vault.pending();
            pending.extend(converted.iter().map(|o| o.id));
            ops.extend(converted);
            vault.set_log(ops, pending);
        } else {
            vault.rederive()?;
        }
        Ok(vault)
    }

    pub fn to_file(&self) -> Result<VaultFile> {
        let json = Zeroizing::new(serde_json::to_string(&self.payload)?);
        Ok(VaultFile {
            version: VERSION,
            kdf: self.kdf.clone(),
            wrapped_key: self.wrapped_key.clone(),
            data: crypto::encryption::encrypt_secret_with_aad(&json, &self.key, DATA_AAD)?,
        })
    }

    pub fn vault_id(&self) -> Uuid {
        self.payload.vault_id
    }

    /// The content another device would get (no local-only fields), e.g. to
    /// [`Vault::merge`] into a copy.
    pub fn shared_payload(&self) -> Payload {
        self.payload.shared(self.epoch())
    }

    pub fn sync_config(&self) -> Option<&SyncConfig> {
        self.payload.sync.as_ref()
    }

    /// Sets the sync settings (e.g. before [`Vault::begin_sync`]). Turning
    /// sync off goes through [`Vault::leave_sync`].
    pub fn set_sync_config(&mut self, sync: Option<SyncConfig>) {
        let same_place = |a: &SyncConfig, b: &SyncConfig| {
            (&a.endpoint, &a.region, &a.bucket, &a.prefix) == (&b.endpoint, &b.region, &b.bucket, &b.prefix)
        };
        if !matches!((&self.payload.sync, &sync), (Some(a), Some(b)) if same_place(a, b)) {
            self.payload.pending_offers.clear();
        }
        self.payload.sync = sync;
    }

    /// Records a pairing offer made here, so that a later sync can delete
    /// its objects after the expiry (see [`Vault::pending_offers`]).
    pub fn add_pending_offer(&mut self, offer: PendingOffer) {
        self.payload.pending_offers.push(offer);
    }

    /// Pairing offers made here whose objects may still be in this vault's
    /// bucket. Cleared whenever the bucket changes or sync is turned off:
    /// deletes meant for one bucket never go to another (what stays in the
    /// old one is sealed and its signed URLs have expired).
    pub fn pending_offers(&self) -> &[PendingOffer] {
        &self.payload.pending_offers
    }

    /// Forgets the offers `ids` (their objects are gone).
    pub fn forget_pending_offers(&mut self, ids: &[Uuid]) {
        self.payload.pending_offers.retain(|o| !ids.contains(&o.id));
    }

    /// Records that a cleanup deleted the objects marked in `deleted` of
    /// offer `id` (adding to what was recorded).
    pub fn mark_pending_deleted(&mut self, id: Uuid, deleted: [bool; 2]) {
        for o in self.payload.pending_offers.iter_mut().filter(|o| o.id == id) {
            o.deleted = [o.deleted[0] || deleted[0], o.deleted[1] || deleted[1]];
        }
    }

    /// Moves the offers `ids` behind the others (their cleanup was tried and
    /// did not finish), so the others get their turn first next time.
    pub fn postpone_pending_offers(&mut self, ids: &[Uuid]) {
        let (later, mut list): (Vec<_>, Vec<_>) =
            self.payload.pending_offers.drain(..).partition(|o| ids.contains(&o.id));
        list.extend(later);
        self.payload.pending_offers = list;
    }

    /// The local key.
    pub fn key(&self) -> &VaultKey {
        &self.key
    }

    pub fn membership(&self) -> Membership {
        match (&self.payload.sync, &self.payload.member) {
            (None, _) => Membership::Off,
            (Some(_), None) => Membership::Legacy,
            (Some(_), Some(m)) => Membership::Member {
                device_id: m.device_id,
                epoch: m.epoch,
            },
        }
    }

    pub fn device_id(&self) -> Option<Uuid> {
        self.payload.member.as_ref().map(|m| m.device_id)
    }

    /// The verified epoch; 0 when this device is no member.
    pub fn epoch(&self) -> u64 {
        self.payload.member.as_ref().map_or(0, |m| m.epoch)
    }

    /// All devices, removed ones included.
    pub fn devices(&self) -> &[Device] {
        &self.payload.devices
    }

    /// The devices not removed that `id` added, directly or through devices
    /// it added (pairing approvals, recovery kits, recoveries from a kit).
    /// Removing `id` alone leaves them their access.
    pub fn added_through(&self, id: Uuid) -> Vec<&Device> {
        let mut found: Vec<&Device> = Vec::new();
        // What the keys `id` replaced (re-keys) added, `id` added too.
        let mut frontier = vec![id];
        let mut current = id;
        while let Some(old) = self
            .payload
            .devices
            .iter()
            .find(|d| d.id == current)
            .and_then(|d| self.rekey_of(d))
        {
            if frontier.contains(&old) {
                break;
            }
            frontier.push(old);
            current = old;
        }
        let lineage = frontier.clone();
        while let Some(parent) = frontier.pop() {
            for d in &self.payload.devices {
                if d.added_by == Some(parent) && !lineage.contains(&d.id) && !found.iter().any(|f| f.id == d.id) {
                    frontier.push(d.id);
                    if !d.is_removed() {
                        found.push(d);
                    }
                }
            }
        }
        found
    }

    fn sync_key(&self, epoch: u64) -> Option<VaultKey> {
        self.payload.sync_keys.iter().find(|k| k.epoch == epoch)?.key.decode()
    }

    /// SHA-256 of the current sync key: the trust anchor a paired device gets.
    pub fn sync_key_hash(&self) -> Option<[u8; 32]> {
        Some(kem::sha256(&*self.sync_key(self.epoch())?))
    }

    /// This device's key: its KEM, as its own entry in the device list
    /// names it, and its private key. Not a field beside the key: a build
    /// that doesn't know such a field drops it on save, and a hybrid seed
    /// also parses as a P-256 scalar; device entries keep every field.
    fn identity(&self) -> Result<(kem::Alg, KemSecret)> {
        let m = self.payload.member.as_ref().ok_or(Error::NotSynced)?;
        let me = self
            .payload
            .devices
            .iter()
            .find(|d| d.id == m.device_id)
            .ok_or(Error::NotSynced)?;
        let alg = kem::Alg::from_name(&me.alg).ok_or_else(|| Error::UnsupportedDevice(me.name.clone()))?;
        Ok((alg, m.secret.decode().ok_or(Error::NotSynced)?))
    }

    /// Makes this device the first member: `me` is the whole device list,
    /// `key` the sync key of epoch 1. Drops a version 2 sync's keys. Until
    /// [`Vault::confirm_upload`], a missing synced copy may be created.
    pub fn begin_sync(&mut self, mut me: Device, secret: &KemSecret, key: &VaultKey) {
        // The vault's own device id becomes the first device's (its ops carry it).
        if let Some(id) = self.payload.device {
            me.id = id;
        }
        self.payload.member = Some(Member {
            device_id: me.id,
            secret: EncodedKey::new(secret),
            epoch: 1,
            confirmed: false,
        });
        self.payload.devices = vec![me];
        self.payload.sync_keys = vec![EpochKey {
            epoch: 1,
            key: EncodedKey::new(key),
        }];
        self.payload.legacy_keys.clear();
        self.payload.pending_upgrade = None;
    }

    /// Before uploading the upgrade of a version 2 sync: this device's new
    /// identity and epoch-1 key, kept locally (not yet in effect) so that a
    /// lost save after the upload can be recovered through its own wrap.
    /// Returns whether one was made now (and must be saved).
    pub fn prepare_upgrade(&mut self, device_name: &str) -> bool {
        if self.membership() != Membership::Legacy || self.payload.pending_upgrade.is_some() {
            return false;
        }
        let (secret, public) = kem::generate();
        self.payload.pending_upgrade = Some(PendingUpgrade {
            device: Device::new(device_name, &public, None),
            secret: EncodedKey::new(&secret),
            key: EncodedKey::new(&crate::new_key()),
        });
        true
    }

    /// This vault with the prepared upgrade in effect (see
    /// [`Vault::prepare_upgrade`]), or `None` without one.
    pub fn upgraded(&self) -> Option<Vault> {
        let p = self.payload.pending_upgrade.as_ref()?;
        let (secret, key) = (p.secret.decode()?, p.key.decode()?);
        let mut out = self.clone();
        // The prepared id, always: it is the one the upload wrapped for.
        out.payload.device = Some(p.device.id);
        out.begin_sync(p.device.clone(), &secret, &key);
        Some(out)
    }

    /// Whether this device may create a missing synced copy: only before
    /// its first confirmed upload after `sync init`.
    pub fn may_create_remote(&self) -> bool {
        self.payload.member.as_ref().is_some_and(|m| !m.confirmed)
    }

    /// Records that a copy at this device's epoch is in the bucket.
    pub fn confirm_upload(&mut self) {
        if let Some(m) = self.payload.member.as_mut() {
            m.confirmed = true;
        }
    }

    /// Whether this device's own key is P-256: a sync replaces it with a
    /// post-quantum one ([`Vault::prepare_rekey`], [`Vault::apply_rekey`]).
    pub fn needs_rekey(&self) -> bool {
        matches!(self.identity(), Ok((kem::Alg::P256, _)))
    }

    /// Before uploading a re-key: this device's new identity (a new device
    /// entry with a post-quantum key, added by and replacing the current
    /// one), kept locally, not yet in effect, so that a lost save after the
    /// upload can be recovered through its own wrap ([`Vault::rekeyed`]).
    /// Returns whether one was made now (and must be saved).
    pub fn prepare_rekey(&mut self) -> bool {
        if !self.needs_rekey() || self.payload.pending_rekey.is_some() {
            return false;
        }
        let Some(me) = self
            .device_id()
            .and_then(|id| self.payload.devices.iter().find(|d| d.id == id))
        else {
            return false;
        };
        let (secret, public) = kem::generate();
        let mut device = Device::new(&me.name, &public, Some(me.id));
        device.replaces = Some(me.id);
        self.payload.pending_rekey = Some(PendingRekey {
            device,
            secret: EncodedKey::new(&secret),
        });
        true
    }

    /// The re-key as uploaded: the prepared identity becomes this device's,
    /// and a new epoch with sync key `key` removes the old one at `at` (unix
    /// ms), so no wrap for a P-256 key is written again. Nothing to do once
    /// this device's key is post-quantum.
    pub fn apply_rekey(&mut self, key: &VaultKey, at: u64) -> Result<()> {
        let Some(p) = self.payload.pending_rekey.take() else {
            return match self.needs_rekey() {
                true => Err(Error::InvalidFile("no prepared re-key".into())),
                false => Ok(()),
            };
        };
        let old = self.device_id().ok_or(Error::NotSynced)?;
        let secret = p.secret.decode().ok_or(Error::NotSynced)?;
        self.payload.device = Some(p.device.id);
        self.set_identity(p.device, &secret)?;
        self.rotate_sync(self.epoch() + 1, key, &[old], at)
    }

    /// The entry that stands for device `id` now: `id`, or what replaced it
    /// (a re-key), and so on. Stops where that is not a single entry.
    pub fn successor(&self, id: Uuid) -> Uuid {
        let mut current = id;
        for _ in 0..self.payload.devices.len() {
            let mut next = self
                .payload
                .devices
                .iter()
                .filter(|d| self.rekey_of(d) == Some(current));
            match (next.next(), next.next()) {
                (Some(d), None) => current = d.id,
                _ => break,
            }
        }
        current
    }

    /// The entry `d` is the re-key of: the one it replaces, if that one added
    /// it and is removed (a re-key's rotation removes it). Any member can
    /// write a new entry, so `replaces` alone proves nothing.
    fn rekey_of(&self, d: &Device) -> Option<Uuid> {
        let old = d.replaces?;
        (d.added_by == Some(old) && self.payload.devices.iter().any(|o| o.id == old && o.is_removed())).then_some(old)
    }

    /// This vault with the prepared re-key's identity in effect but no new
    /// epoch: for a copy that already holds the re-key (its upload went out,
    /// the local save after it was lost). `None` without one.
    pub fn rekeyed(&self) -> Option<Vault> {
        let p = self.payload.pending_rekey.as_ref()?;
        let secret = p.secret.decode()?;
        let mut out = self.clone();
        out.payload.pending_rekey = None;
        out.payload.device = Some(p.device.id);
        out.set_identity(p.device.clone(), &secret).ok()?;
        Some(out)
    }

    /// Turns sync off: forgets the settings, this device's membership, the
    /// device list and the sync keys. Entries stay.
    pub fn leave_sync(&mut self) {
        self.payload.pending_upgrade = None;
        self.payload.pending_rekey = None;
        self.payload.pending_offers.clear();
        self.payload.sync = None;
        self.payload.member = None;
        self.payload.devices.clear();
        self.payload.sync_keys.clear();
        self.payload.legacy_keys.clear();
    }

    /// Adds a device (same epoch: it gets a wrap with the next upload). A
    /// known id, removed or not, is left as it is.
    pub fn add_device(&mut self, device: Device) {
        if !self.payload.devices.iter().any(|d| d.id == device.id) {
            self.payload.devices.push(device);
        }
    }

    /// Makes `device` (added if new) this device's identity, with `secret`.
    pub fn set_identity(&mut self, device: Device, secret: &KemSecret) -> Result<()> {
        let id = device.id;
        self.add_device(device);
        let m = self.payload.member.as_mut().ok_or(Error::NotSynced)?;
        m.device_id = id;
        m.secret = EncodedKey::new(secret);
        Ok(())
    }

    /// A new epoch: `key` becomes the sync key of `epoch` (above the current
    /// one), `remove` are marked removed at `at` (unix ms). Uploads after
    /// this wrap the key for the remaining devices only.
    pub fn rotate_sync(&mut self, epoch: u64, key: &VaultKey, remove: &[Uuid], at: u64) -> Result<()> {
        let current = self.epoch();
        if self.payload.member.is_none() {
            return Err(Error::NotSynced);
        }
        if epoch <= current {
            return Err(Error::InvalidFile("a new epoch must be above the current one".into()));
        }
        for d in self.payload.devices.iter_mut().filter(|d| remove.contains(&d.id)) {
            d.removed_at.get_or_insert(at);
        }
        self.payload.sync_keys.push(EpochKey {
            epoch,
            key: EncodedKey::new(key),
        });
        if let Some(m) = self.payload.member.as_mut() {
            m.epoch = epoch;
        }
        self.payload.repaired_from = None;
        Ok(())
    }

    /// A4: marks this vault's next upload as a repair of epoch `replaced`
    /// (after [`Vault::rotate_sync`]).
    pub fn set_repaired_from(&mut self, replaced: u64) {
        self.payload.repaired_from = Some(replaced);
    }

    /// Re-wraps the local key under a new master password (fresh salt).
    pub fn change_password(&mut self, new_password: &str, kdf: KdfParams) -> Result<()> {
        if new_password.is_empty() {
            return Err(Error::EmptyPassword);
        }
        self.wrapped_key = wrap_key(&self.key, new_password, &kdf)?;
        self.kdf = kdf;
        Ok(())
    }

    /// Replaces the local key with a fresh one, re-wrapped under `password`
    /// (which must be the current master password). Everything encrypted
    /// with the old key — old copies of this file, the biometric keystore,
    /// unlocked sessions elsewhere — stops working with the new file. Purely
    /// local: sync keys and other devices are not affected.
    pub fn rotate_key(&mut self, password: &str, kdf: KdfParams) -> Result<()> {
        open(&self.wrapped_key, &*self.kdf.derive(password)?, KEY_AAD)?;
        let key = Zeroizing::new(crypto::encryption::generate_key());
        self.wrapped_key = wrap_key(&key, password, &kdf)?;
        self.kdf = kdf;
        self.key = key;
        Ok(())
    }

    /// The vaults this one links (see [`Link`]); records this build can't
    /// read are left out (see [`Links`]).
    pub fn links(&self) -> Vec<Link> {
        self.payload.links.read()
    }

    /// Links the vault file at `path` with its local `key`, replacing an
    /// earlier link to the same path and clearing a "kept apart" mark.
    /// Fails for a path that isn't UTF-8.
    pub fn link(&mut self, path: PathBuf, key: &VaultKey) -> Result<()> {
        let link = Link {
            path,
            key: EncodedKey::new(key),
        };
        let record = serde_json::to_value(&link)?;
        self.unlink(&link.path);
        self.payload.kept_apart.remove(&link.path);
        self.payload.links.push(record);
        Ok(())
    }

    /// Removes the link to `path`; whether there was one.
    pub fn unlink(&mut self, path: &Path) -> bool {
        self.payload.links.remove(path)
    }

    /// Vaults kept out of All Vaults: the app doesn't offer to link them.
    pub fn kept_apart(&self) -> Vec<PathBuf> {
        self.payload.kept_apart.paths()
    }

    /// Unlinks the vault at `path` and keeps it apart. Fails for a path that
    /// isn't UTF-8.
    pub fn keep_apart(&mut self, path: &Path) -> Result<()> {
        let record =
            serde_json::json!({ "path": path.to_str().ok_or(Error::InvalidFile("path is not UTF-8".into()))? });
        self.unlink(path);
        self.payload.kept_apart.remove(path);
        self.payload.kept_apart.push(record);
        Ok(())
    }

    /// Opens every linked vault with its stored key (no password hashing).
    /// One level: a linked vault's own links are not followed. A link whose
    /// path is not a file (missing, a directory, a FIFO) or whose file no
    /// longer opens with the key (after `riegel rotate-key`) fails alone,
    /// and is never read unless it is a regular file.
    pub fn open_links(&self) -> Vec<(PathBuf, Result<Vault>)> {
        let open = |l: &Link| {
            if !std::fs::metadata(&l.path)?.is_file() {
                return Err(Error::InvalidFile("not a file".into()));
            }
            let key = l.key.decode().ok_or(Error::Unlock)?;
            Vault::unlock_with_key(&VaultFile::load(&l.path)?, key)
        };
        self.links().iter().map(|l| (l.path.clone(), open(l))).collect()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn get(&self, id: Uuid) -> Result<&Entry> {
        self.entries().iter().find(|e| e.id == id).ok_or(Error::NotFound)
    }

    pub fn agent_access(&self, id: Uuid) -> AgentAccess {
        if self.payload.local_github_issues.contains_key(&id) {
            AgentAccess::ProxyOnly
        } else if self.payload.local_agent_access.contains(&id) {
            AgentAccess::Environment
        } else {
            AgentAccess::Off
        }
    }

    /// Only fixed command templates cross the discovery boundary. Even custom
    /// request paths and repository names can contain private information.
    pub fn capabilities(&self) -> BTreeSet<&'static str> {
        let mut commands = BTreeSet::new();
        for (&id, repo) in &self.payload.local_github_issues {
            if let Some(repo) = repo
                && valid_github_repository(repo)
                && self.github_issues_token(repo).is_ok()
            {
                commands.insert("riegel request github issue get OWNER/REPO NUMBER");
            }
            for policy in self.http_policies(id) {
                if self.http_get_token(&policy.host, &policy.path).is_err() {
                    continue;
                }
                commands.insert(match policy.preset() {
                    Some(Preset::CloudflareVerify) => "riegel request cloudflare verify",
                    Some(Preset::CloudflareZones) => "riegel request cloudflare zones list",
                    Some(Preset::GithubRepo(_)) => "riegel request github repo get OWNER/REPO",
                    None => "riegel request HOST GET /exact/path",
                });
            }
        }
        commands
    }

    pub fn set_agent_access(&mut self, id: Uuid, mode: AgentAccess) -> Result<()> {
        self.get(id)?;
        if mode == AgentAccess::Environment {
            self.payload.local_agent_access.insert(id);
        } else {
            self.payload.local_agent_access.remove(&id);
        }
        if mode == AgentAccess::ProxyOnly {
            self.payload.local_github_issues.entry(id).or_default();
        } else {
            self.payload.local_github_issues.remove(&id);
            self.clear_http(id);
        }
        Ok(())
    }

    pub fn clear_proxy_binding(&mut self, id: Uuid) -> Result<()> {
        let binding = self
            .payload
            .local_github_issues
            .get_mut(&id)
            .ok_or(Error::AgentAccess("Select Proxy only first."))?;
        *binding = None;
        self.clear_http(id);
        Ok(())
    }

    pub fn github_repository(&self, id: Uuid) -> Option<&str> {
        self.payload.local_github_issues.get(&id)?.as_deref()
    }

    pub fn bind_github_issues(&mut self, id: Uuid, repo: &str) -> Result<()> {
        if !valid_github_repository(repo) {
            return Err(Error::AgentAccess("Enter a GitHub repository as owner/repo."));
        }
        if self.agent_access(id) != AgentAccess::ProxyOnly {
            return Err(Error::AgentAccess("Select Proxy only first."));
        }
        self.github_token(id)?;
        if self.entries.iter().any(|e| {
            e.id != id
                && self
                    .github_repository(e.id)
                    .is_some_and(|r| r.eq_ignore_ascii_case(repo))
        }) {
            return Err(Error::AgentAccess("Another entry already serves this repository."));
        }
        if !self
            .http_policies(id)
            .all(|p| p.preset() == Some(Preset::GithubRepo(repo.to_owned())))
        {
            self.clear_http(id);
        }
        self.payload.local_github_issues.insert(id, Some(repo.to_owned()));
        Ok(())
    }

    pub fn clear_github_issues(&mut self, id: Uuid) {
        if let Some(repo) = self.payload.local_github_issues.get_mut(&id) {
            *repo = None;
        }
    }

    fn clear_http(&mut self, id: Uuid) {
        self.payload.local_http_get.remove(&id);
        self.payload.local_http_extra.remove(&id);
    }

    pub fn http_policies(&self, id: Uuid) -> impl Iterator<Item = &HttpPolicy> {
        self.payload
            .local_http_get
            .get(&id)
            .into_iter()
            .chain(self.payload.local_http_extra.get(&id).into_iter().flatten())
    }

    pub fn remove_http_get(&mut self, id: Uuid, path: &str) {
        if self.payload.local_http_get.get(&id).is_some_and(|p| p.path == path) {
            self.payload.local_http_get.remove(&id);
            if let Some(next) = self.payload.local_http_extra.get_mut(&id).and_then(Vec::pop) {
                self.payload.local_http_get.insert(id, next);
            }
        }
        if let Some(extra) = self.payload.local_http_extra.get_mut(&id) {
            extra.retain(|p| p.path != path);
            if extra.is_empty() {
                self.payload.local_http_extra.remove(&id);
            }
        }
    }

    pub fn bind_preset(&mut self, id: Uuid, preset: &Preset) -> Result<()> {
        if let Preset::GithubRepo(repo) = preset {
            if !valid_github_repository(repo) {
                return Err(Error::AgentAccess("Enter a GitHub repository as owner/repo."));
            }
            self.github_token(id)?;
        }
        let (host, path, fields) = preset.target();
        self.bind_http_get(id, host, &path, fields)
    }

    pub fn bind_http_get(&mut self, id: Uuid, host: &str, path: &str, fields: &str) -> Result<()> {
        if self.agent_access(id) != AgentAccess::ProxyOnly {
            return Err(Error::AgentAccess("Select Proxy only first."));
        }
        let policy = HttpPolicy::new(host, path, fields, &self.get(id)?.password)?;
        if self.http_policies(id).any(|p| p.host != host) {
            return Err(Error::AgentAccess(
                "Remove existing actions before changing the API host.",
            ));
        }
        if self
            .payload
            .local_http_get
            .keys()
            .any(|&other| self.http_policies(other).any(|p| p.host == host && p.path == path))
        {
            return Err(Error::AgentAccess("An entry already serves this endpoint."));
        }
        if let Some(repo) = self.github_repository(id)
            && policy.preset() != Some(Preset::GithubRepo(repo.to_owned()))
        {
            self.clear_github_issues(id);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = self.payload.local_http_get.entry(id) {
            slot.insert(policy);
        } else {
            self.payload.local_http_extra.entry(id).or_default().push(policy);
        }
        Ok(())
    }

    pub fn http_get_token(&self, host: &str, path: &str) -> Result<(&HttpPolicy, &str)> {
        let mut matches = self
            .payload
            .local_http_get
            .keys()
            .flat_map(|&id| self.http_policies(id).map(move |p| (id, p)))
            .filter(|(_, p)| p.host == host && p.path == path);
        let Some((id, policy)) = matches.next() else {
            return Err(Error::AgentAccess("No matching HTTP policy."));
        };
        let token = self.get(id)?.password.as_str();
        if matches.next().is_some() || self.agent_access(id) != AgentAccess::ProxyOnly || !policy.matches_token(token) {
            return Err(Error::AgentAccess("Rebind this HTTP endpoint in the desktop app."));
        }
        Ok((policy, token))
    }

    fn github_token(&self, id: Uuid) -> Result<&str> {
        let token = self.get(id)?.password.as_str();
        if !token
            .strip_prefix("github_pat_")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        {
            return Err(Error::AgentAccess(
                "Store a fine-grained GitHub token in the password field.",
            ));
        }
        Ok(token)
    }

    pub fn github_issues_token(&self, repo: &str) -> Result<&str> {
        let mut matches = self.entries.iter().filter(|e| {
            self.github_repository(e.id)
                .is_some_and(|r| r.eq_ignore_ascii_case(repo))
        });
        let Some(e) = matches.next() else {
            return Err(Error::AgentAccess(
                "No proxy entry is configured for this repository on this device.",
            ));
        };
        if matches.next().is_some() {
            return Err(Error::AgentAccess("Multiple proxy entries match this repository."));
        }
        self.github_token(e.id)
    }

    /// The device id this vault's ops carry: its sync identity, else the
    /// local one made when the vault was created or converted.
    pub fn log_device(&self) -> Uuid {
        self.payload
            .member
            .as_ref()
            .map(|m| m.device_id)
            .or(self.payload.device)
            .unwrap_or_default()
    }

    fn parsed(&self) -> Result<Vec<Op>> {
        parse_ops(self.payload.vault_id, &self.payload.ops)
    }

    /// Own ops not yet in an accepted copy or a confirmed upload.
    fn pending(&self) -> BTreeSet<OpId> {
        self.payload.pending.iter().filter_map(|s| log::decode_id(s)).collect()
    }

    /// Stores `ops` (in this order) as the log after retention (P), with the
    /// pending flags of the ops that stay; pending ops a purge removes are
    /// set aside (P2).
    fn set_log(&mut self, ops: Vec<Op>, pending: BTreeSet<OpId>) {
        let keep = log::retained(&ops);
        let now = now_ms() / 1000;
        // Only a purge sets aside here (top-ten retention just drops): ops
        // pending on this device, or all of them when this device's clock
        // says the purge came before the deletion's 90 days were up.
        let purged = log::purged(&ops);
        if !purged.is_empty() {
            // One pass: the latest deletion time of each purged entry.
            let mut deleted_at: std::collections::BTreeMap<Uuid, u64> = std::collections::BTreeMap::new();
            for o in ops.iter().filter(|o| purged.contains_key(&o.body.entry)) {
                if o.sets_true(log::DELETED) {
                    let t = deleted_at.entry(o.body.entry).or_default();
                    *t = (*t).max(o.body.time);
                }
            }
            for op in ops
                .iter()
                .filter(|o| !keep.contains(&o.id) && purged.contains_key(&o.body.entry))
            {
                let early = deleted_at
                    .get(&op.body.entry)
                    .is_none_or(|t| t.saturating_add(log::PURGE_AFTER_SECS) > now);
                if early || pending.contains(&op.id) {
                    self.set_aside_op(op, "removed by a purge", now);
                }
            }
        }
        let kept: Vec<Op> = ops.into_iter().filter(|o| keep.contains(&o.id)).collect();
        self.payload.pending = kept
            .iter()
            .filter(|o| pending.contains(&o.id))
            .map(|o| log::encode_id(&o.id))
            .collect();
        // A delete and a restore can arrive together in one sync. Only new
        // deletions revoke grants, so a later explicit re-grant survives.
        if !self.payload.local_agent_access.is_empty() || !self.payload.local_github_issues.is_empty() {
            let known: std::collections::HashSet<_> = self.payload.ops.iter().map(|t| t.0.as_str()).collect();
            for op in kept
                .iter()
                .filter(|o| o.sets_true(log::DELETED) && !known.contains(o.text.0.as_str()))
            {
                self.payload.local_agent_access.remove(&op.body.entry);
                self.payload.local_http_get.remove(&op.body.entry);
                self.payload.local_http_extra.remove(&op.body.entry);
                if let Some(repo) = self.payload.local_github_issues.get_mut(&op.body.entry) {
                    *repo = None;
                }
            }
        }
        self.payload.ops = kept.iter().map(|o| o.text.clone()).collect();
        self.derive_entries(&kept);
    }

    /// Moves `op` to the set-aside store, once.
    fn set_aside_op(&mut self, op: &Op, reason: &str, now: u64) {
        if !self.payload.set_aside.iter().any(|s| s.op == op.text) {
            self.payload.set_aside.push(SetAside {
                op: op.text.clone(),
                reason: reason.into(),
                at: now,
            });
        }
    }

    /// Recomputes the entries from the log (after a load).
    fn rederive(&mut self) -> Result<()> {
        let ops = self.parsed()?;
        self.derive_entries(&ops);
        Ok(())
    }

    fn derive_entries(&mut self, ops: &[Op]) {
        let previous = std::mem::replace(&mut self.entries, log::state(ops).0);
        // Deleting an entry, locally or through sync, also revokes access.
        self.payload
            .local_agent_access
            .retain(|id| self.entries.iter().any(|e| e.id == *id));
        self.payload.local_http_get.retain(|id, p| {
            self.payload.local_github_issues.get(id).is_some_and(|repo| {
                repo.as_ref()
                    .is_none_or(|r| p.preset() == Some(Preset::GithubRepo(r.clone())))
            }) && self.entries.iter().any(|e| e.id == *id && p.matches_token(&e.password))
        });
        self.payload.local_http_extra.retain(|id, extra| {
            let Some(first) = self.payload.local_http_get.get(id) else {
                return false;
            };
            let Some(entry) = self.entries.iter().find(|e| e.id == *id) else {
                return false;
            };
            extra.retain(|p| p.host == first.host && p.matches_token(&entry.password));
            !extra.is_empty()
        });
        // Deletion revokes the grant without opening raw CLI access to history.
        for (id, repo) in &mut self.payload.local_github_issues {
            if self
                .entries
                .iter()
                .find(|e| e.id == *id)
                .is_none_or(|e| previous.iter().any(|old| old.id == *id && old.password != e.password))
            {
                *repo = None;
            }
        }
    }

    /// Format 3 and older content (entries, tombstones) of `payload` as ops.
    fn converted(vault_id: Uuid, payload: &mut Payload) -> Result<Vec<Op>> {
        let mut out = Vec::new();
        for e in std::mem::take(&mut payload.entries) {
            out.extend(log::convert_stored_entry(vault_id, &e)?);
        }
        for t in std::mem::take(&mut payload.tombstones) {
            out.extend(log::convert_tombstone(vault_id, t.id, t.deleted_at)?);
        }
        Ok(out)
    }

    /// W1–W3: appends a pending own op setting `values` on `entry`.
    pub(crate) fn write(&mut self, entry: Uuid, values: log::Values) -> Result<()> {
        self.append(entry, values, now_ms() / 1000, true)
    }

    fn append(&mut self, entry: Uuid, values: log::Values, time: u64, pending: bool) -> Result<()> {
        if values.0.is_empty() {
            return Ok(());
        }
        let mut ops = self.parsed()?;
        let op = log::new_op(self.payload.vault_id, &ops, self.log_device(), time, entry, values)?;
        let mut flags = self.pending();
        if pending {
            flags.insert(op.id);
        }
        ops.push(op);
        self.set_log(ops, flags);
        Ok(())
    }

    /// Import fresh ids in one log pass. Rebuilding the whole log per row
    /// makes a typical password manager export prohibitively slow.
    pub(crate) fn add_logins(&mut self, rows: Vec<EntryInput>) -> Result<()> {
        let mut ops = self.parsed()?;
        let mut pending = self.pending();
        let now = now_ms() / 1000;
        for row in rows {
            let e = Entry::new(row);
            let op = log::new_op(self.vault_id(), &[], self.log_device(), now, e.id, log::fields_of(&e))?;
            pending.insert(op.id);
            ops.push(op);
        }
        self.set_log(ops, pending);
        Ok(())
    }

    /// A standalone copy for backup or restore. Only the entry log and
    /// set-aside changes cross over. In particular no linked keys, device
    /// membership or storage credentials belong in the new vault.
    pub fn offline_copy(&self, password: &str) -> Result<Self> {
        let mut copy = Self::create(password, KdfParams::new())?;
        copy.payload.ops.clone_from(&self.payload.ops);
        copy.payload.set_aside.clone_from(&self.payload.set_aside);
        copy.rederive()?;
        // Op ids include the vault id and break ties between concurrent edits.
        if copy.entries != self.entries {
            return Err(Error::InvalidFile("copy would change conflict resolution".into()));
        }
        Ok(copy)
    }

    pub fn add(&mut self, input: EntryInput) -> &Entry {
        let entry = Entry::new(input);
        let id = entry.id;
        self.write(id, log::fields_of(&entry))
            .expect("a new entry's op is always valid");
        self.get(id).expect("just added")
    }

    /// Sets the fields of `id` that `input` changes, keeping the fields this
    /// build doesn't know.
    pub fn update(&mut self, id: Uuid, input: EntryInput) -> Result<()> {
        let current = self.get(id)?.clone();
        let mut next = Entry::new(input);
        next.id = id;
        next.unknown = current.unknown.clone();
        // No editor shows the passkey: it stays as stored.
        next.passkey = current.passkey.clone();
        if current.match_mode == MatchMode::Unsupported && next.match_mode == MatchMode::Domain {
            // The editor shows no mode it doesn't know: keep the stored one.
            next.match_mode = MatchMode::Unsupported;
        }
        let (old, mut new) = (log::fields_of(&current), log::fields_of(&next));
        new.0.retain(|k, v| old.0.get(k) != Some(v));
        self.write(id, new)
    }

    /// Deletes an entry (`_deleted` = true); it stays restorable with
    /// [`Vault::undelete`] until it is purged.
    pub fn remove(&mut self, id: Uuid) -> Result<Entry> {
        let entry = self.get(id)?.clone();
        self.write(id, [(log::DELETED.to_owned(), serde_json::Value::Bool(true))].into())?;
        Ok(entry)
    }

    /// Deleted entries that are not purged yet.
    pub fn deleted(&self) -> Result<Vec<log::Deleted>> {
        Ok(log::state(&self.parsed()?).1)
    }

    /// Restores a deleted, not purged entry (`_deleted` = false).
    pub fn undelete(&mut self, id: Uuid) -> Result<()> {
        if self.is_purged(id) {
            return Err(Error::Purged);
        }
        if !self.deleted()?.iter().any(|d| d.entry.id == id) {
            return Err(Error::NotFound);
        }
        self.write(id, [(log::DELETED.to_owned(), serde_json::Value::Bool(false))].into())
    }

    /// Every change of entry `id` (also set-aside ones), newest first.
    pub fn history(&self, id: Uuid) -> Result<Vec<log::HistoryItem>> {
        let (ops, aside) = (self.parsed()?, self.set_aside_ops()?);
        let mut items = log::history(&ops, &aside, id);
        // The entry's state once, then each version against it.
        let state = PlanState::of(&ops, id);
        for h in &mut items {
            h.restorable = ops
                .iter()
                .chain(&aside)
                .find(|o| o.id == h.op)
                .is_some_and(|o| state.plan(o).is_ok());
        }
        Ok(items)
    }

    /// The value `field` had in version `op` of entry `id` (`None`: the
    /// version didn't set it; a passkey only as its summary). Reads that one
    /// op; no history is built.
    pub fn version_value(&self, id: Uuid, op: OpId, field: &str) -> Result<Option<serde_json::Value>> {
        // The id is a hash of the stored text: find the one op by it, then
        // parse only that one (its error, if any, is the answer).
        let vault_id = self.payload.vault_id;
        let text = self
            .payload
            .ops
            .iter()
            .chain(self.payload.set_aside.iter().map(|s| &s.op))
            .find(|t| log::op_id(vault_id, &t.0) == op)
            .ok_or(Error::NoSuchVersion)?;
        let source = Op::parse(vault_id, text)?;
        if source.body.entry != id {
            return Err(Error::NoSuchVersion);
        }
        Ok(source.body.fields.get(field).map(|f| log::shown_value(field, &f.value)))
    }

    fn set_aside_ops(&self) -> Result<Vec<Op>> {
        self.payload
            .set_aside
            .iter()
            .map(|s| Op::parse(self.payload.vault_id, &s.op))
            .collect()
    }

    /// Entries that have set-aside changes: id and the latest name known
    /// from those changes or the log ("" if none).
    pub fn set_aside_entries(&self) -> Result<Vec<(Uuid, String)>> {
        let aside = self.set_aside_ops()?;
        let mut out: Vec<(Uuid, String)> = Vec::new();
        for op in &aside {
            if out.iter().any(|(e, _)| *e == op.body.entry) {
                continue;
            }
            let name = aside
                .iter()
                .filter(|o| o.body.entry == op.body.entry)
                .filter_map(|o| {
                    o.body
                        .fields
                        .get("name")
                        .map(|f| (f.rev, f.value.as_str().unwrap_or("").to_owned()))
                })
                .max()
                .map(|(_, n)| n)
                .or_else(|| self.get(op.body.entry).ok().map(|e| e.name.clone()))
                .unwrap_or_default();
            out.push((op.body.entry, name));
        }
        Ok(out)
    }

    /// What [`Vault::restore`] would write, or why it refuses.
    fn restore_plan(&self, id: Uuid, op: OpId) -> Result<(Uuid, log::Values)> {
        let (ops, aside) = (self.parsed()?, self.set_aside_ops()?);
        let source = ops
            .iter()
            .chain(&aside)
            .find(|o| o.id == op && o.body.entry == id)
            .ok_or(Error::NoSuchVersion)?;
        PlanState::of(&ops, id).plan(source)
    }

    /// Whether entry `id` was purged (it can never come back).
    pub fn is_purged(&self, id: Uuid) -> bool {
        self.parsed().is_ok_and(|ops| log::purged(&ops).contains_key(&id))
    }

    /// The values `op` set on entry `id`, written again as a new own op
    /// (W5). For a purged entry the values go into a **new** entry (a purged
    /// id never comes back). Refused, before anything is written, when the
    /// result would not be a readable entry: a change without values (a
    /// delete, a purge, only nulls) or an entry that is deleted (undelete
    /// it first). Returns the id of the readable entry; a set-aside source
    /// then leaves the store.
    pub fn restore(&mut self, id: Uuid, op: OpId) -> Result<Uuid> {
        let (target, values) = self.restore_plan(id, op)?;
        self.write(target, values)?;
        self.get(target)?;
        // A purged id restores under a fresh id. Keep raw reads blocked without re-granting access.
        if target != id && self.agent_access(id) == AgentAccess::ProxyOnly {
            self.set_agent_access(target, AgentAccess::ProxyOnly)?;
        }
        let vault_id = self.payload.vault_id;
        self.payload.set_aside.retain(|s| log::op_id(vault_id, &s.op.0) != op);
        Ok(target)
    }

    /// Tests: this copy acts as another device that got the same ops by sync.
    #[cfg(test)]
    pub(crate) fn as_other_device(&mut self) {
        self.payload.device = Some(Uuid::new_v4());
        self.payload.member = None;
        self.payload.pending.clear();
    }

    #[cfg(test)]
    pub(crate) fn payload_mut(&mut self) -> &mut Payload {
        &mut self.payload
    }

    /// The set-aside store (H6).
    pub fn set_aside(&self) -> &[SetAside] {
        &self.payload.set_aside
    }

    /// Discards set-aside ops older than 90 days by this device's clock.
    pub fn expire_set_aside(&mut self, now_secs: u64) -> bool {
        let before = self.payload.set_aside.len();
        self.payload
            .set_aside
            .retain(|s| s.at.saturating_add(log::PURGE_AFTER_SECS) > now_secs);
        before != self.payload.set_aside.len()
    }

    /// W4: writes a purge op for every deleted entry whose delete is more
    /// than 90 days old by this device's clock. A purge is `_purge` = true at
    /// rev 1 (it needs no rev), never pending: after an epoch advance it is
    /// written again from the accepted state if still due. An entry that
    /// fails is skipped, never the others. Returns whether it wrote any.
    pub fn write_due_purges(&mut self, now_secs: u64) -> Result<bool> {
        let due: Vec<Uuid> = self
            .deleted()?
            .into_iter()
            .filter(|d| d.deleted_at.saturating_add(log::PURGE_AFTER_SECS) <= now_secs)
            .map(|d| d.entry.id)
            .collect();
        let mut ops = self.parsed()?;
        let mut wrote = false;
        for id in due {
            let body = log::Body {
                device: self.log_device(),
                time: now_secs,
                entry: id,
                fields: [(
                    log::PURGE.to_owned(),
                    log::FieldValue {
                        rev: 1,
                        value: serde_json::Value::Bool(true),
                    },
                )]
                .into(),
            };
            if let Ok(op) = Op::write(self.payload.vault_id, body) {
                ops.push(op);
                wrote = true;
            }
        }
        if wrote {
            let pending = self.pending();
            self.set_log(ops, pending);
        }
        Ok(wrote)
    }

    /// Purges and set-aside expiry, by this device's clock: run on every
    /// save and every sync. Returns whether anything changed.
    pub fn housekeep(&mut self, now_secs: u64) -> Result<bool> {
        let purged = self.write_due_purges(now_secs)?;
        Ok(self.expire_set_aside(now_secs) | purged)
    }

    /// M4: the ops of a confirmed upload count as synced (no longer pending),
    /// and this device has written format 4.
    pub fn mark_synced(&mut self, uploaded: &Payload) {
        let ids: BTreeSet<String> = uploaded
            .ops
            .iter()
            .map(|t| log::encode_id(&log::op_id(uploaded.vault_id, &t.0)))
            .collect();
        self.payload.pending.retain(|p| !ids.contains(p));
        self.payload.format_seen = self.payload.format_seen.max(REMOTE_VERSION);
    }

    /// How many own changes are not in the synced copy yet.
    pub fn unsynced_changes(&self) -> usize {
        self.payload.pending.len()
    }

    /// Notices for the user (dropped or restored changes); cleared by
    /// [`Vault::take_notices`].
    pub fn notices(&self) -> Vec<Notice> {
        let ids = self.notice_ids();
        ids.into_iter()
            .zip(&self.payload.notices)
            .map(|(id, text)| Notice { id, text: text.clone() })
            .collect()
    }

    /// Per notice: the stored id when its entry belongs to that text (same
    /// position, matching hash), else an id derived from position and text,
    /// the same on every load until it is stored. So a build that doesn't
    /// keep ids may clear or add notices: a stale id never names another
    /// notice, and an id shown before a reload still acknowledges its own.
    fn notice_ids(&self) -> Vec<Uuid> {
        self.payload
            .notices
            .iter()
            .enumerate()
            .map(|(i, text)| {
                let hash = notice_hash(text);
                if let Some(stored) = self.payload.notice_ids.get(i).filter(|s| s.hash == hash) {
                    return stored.id;
                }
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(b"riegel notice id v1");
                h.update(self.payload.vault_id.as_bytes());
                h.update((i as u64).to_le_bytes());
                h.update(text.as_bytes());
                Uuid::from_bytes(h.finalize()[..16].try_into().expect("16 bytes"))
            })
            .collect()
    }

    /// Stores `ids` (one per notice, same order) with their texts' hashes.
    fn store_notice_ids(&mut self, ids: Vec<Uuid>) {
        self.payload.notice_ids = ids
            .into_iter()
            .zip(&self.payload.notices)
            .map(|(id, text)| NoticeId {
                id,
                hash: notice_hash(text),
            })
            .collect();
    }

    fn push_notice(&mut self, text: String) {
        let mut ids = self.notice_ids();
        ids.push(Uuid::new_v4());
        self.payload.notices.push(text);
        self.store_notice_ids(ids);
    }

    /// All notices' texts, removed (the CLI prints them once).
    pub fn take_notices(&mut self) -> Vec<String> {
        self.payload.notice_ids.clear();
        std::mem::take(&mut self.payload.notices)
    }

    /// Acknowledges the notice `id`; false if it is already gone (already
    /// dismissed). Stores the ids of the rest.
    pub fn remove_notice(&mut self, id: Uuid) -> bool {
        let mut ids = self.notice_ids();
        let Some(i) = ids.iter().position(|n| *n == id) else {
            return false;
        };
        ids.remove(i);
        self.payload.notices.remove(i);
        self.store_notice_ids(ids);
        true
    }

    /// Entries for `page_url`, same-host matches before subdomain matches.
    pub fn matching(&self, page_url: &str) -> Vec<&Entry> {
        let mut ranked: Vec<_> = self
            .entries()
            .iter()
            .filter(|e| self.agent_access(e.id) != AgentAccess::ProxyOnly)
            .filter_map(|e| Some((e.match_rank(page_url)?, e)))
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        ranked.into_iter().map(|(_, e)| e).collect()
    }

    /// Entries for a user-typed `query`: an id, else names equal to it
    /// (ignoring case), else names containing it.
    pub fn find(&self, query: &str) -> Vec<&Entry> {
        if let Ok(id) = query.parse::<Uuid>() {
            return self.get(id).into_iter().collect();
        }
        let q = query.to_lowercase();
        let exact: Vec<_> = self.entries().iter().filter(|e| e.name.to_lowercase() == q).collect();
        if !exact.is_empty() {
            return exact;
        }
        self.entries()
            .iter()
            .filter(|e| e.name.to_lowercase().contains(&q))
            .collect()
    }

    /// Usable passkeys of `rp_id` (only those in `allow` when it is not
    /// empty): entry id, entry name, user name, credential id. Their keys
    /// are not decoded here.
    pub fn passkeys_for(&self, rp_id: &str, allow: &[Vec<u8>]) -> Vec<(Uuid, String, String, Vec<u8>)> {
        self.entries()
            .iter()
            .filter_map(|e| {
                let p = e.passkey_public()?;
                (p.rp_id == rp_id && (allow.is_empty() || allow.contains(&p.credential_id)))
                    .then(|| (e.id, e.name.clone(), p.user_name.clone(), p.credential_id.clone()))
            })
            .collect()
    }

    /// Whether one of the credentials in `exclude` is a usable passkey of `rp_id` here.
    pub fn has_excluded(&self, rp_id: &str, exclude: &[Vec<u8>]) -> bool {
        !exclude.is_empty() && !self.passkeys_for(rp_id, exclude).is_empty()
    }

    /// Stores `passkey` on entry `entry` (a passkey there is replaced and
    /// stays in the history), or with `None` in a new entry named after its
    /// site, with an empty password. Returns the entry's id.
    pub fn save_passkey(&mut self, passkey: &crate::passkey::Passkey, entry: Option<Uuid>) -> Result<Uuid> {
        let text = serde_json::Value::String(passkey.to_text());
        if let Some(id) = entry {
            self.get(id)?;
            self.write(id, [(log::PASSKEY.to_owned(), text)].into())?;
            return Ok(id);
        }
        let mut input = EntryInput::default();
        input.name = passkey.rp_id.clone();
        input.url = Some(format!("https://{}", passkey.rp_id));
        input.username = passkey.user_name.clone();
        let e = Entry::new(input);
        let mut values = log::fields_of(&e);
        values.0.insert(log::PASSKEY.to_owned(), text);
        self.write(e.id, values)?;
        Ok(e.id)
    }

    /// The entry a new passkey of `rp_id` for `user_name` belongs to: the one
    /// entry without a passkey for `https://<rp_id>` with that username, if
    /// exactly one.
    pub fn suggest_entry_for_passkey(&self, rp_id: &str, user_name: &str) -> Option<Uuid> {
        let url = format!("https://{rp_id}");
        let found: Vec<&Entry> = self
            .entries()
            .iter()
            .filter(|e| e.passkey.is_none() && e.username == user_name && e.matches_url(&url))
            .collect();
        match found.as_slice() {
            [e] => Some(e.id),
            _ => None,
        }
    }

    /// Removes the entry's passkey (it stays in the history).
    pub fn remove_passkey(&mut self, id: Uuid) -> Result<()> {
        if self.get(id)?.passkey.is_none() {
            return Ok(());
        }
        self.write(id, [(log::PASSKEY.to_owned(), serde_json::Value::Null)].into())
    }

    /// Sets or (with `None`) removes the one-time code secret. Validated.
    pub fn set_otp(&mut self, id: Uuid, otp: Option<String>) -> Result<()> {
        if let Some(s) = &otp {
            crate::Otp::parse(s)?;
        }
        if self.get(id)?.otp == otp {
            return Ok(());
        }
        self.write(
            id,
            [(
                "otp".to_owned(),
                otp.map_or(serde_json::Value::Null, serde_json::Value::String),
            )]
            .into(),
        )
    }

    pub fn set_match_mode(&mut self, id: Uuid, mode: MatchMode) -> Result<()> {
        if mode == MatchMode::Unsupported {
            return Err(Error::InvalidFile("that match mode is not supported".into()));
        }
        if self.get(id)?.match_mode == mode {
            return Ok(());
        }
        self.write(id, [("match_mode".to_owned(), serde_json::to_value(mode)?)].into())
    }

    /// M: merges a verified copy of this vault at the same epoch (or this
    /// vault's own): union of the ops (M1), retention (M2), the rollback
    /// notice (M3), synced flags (M4); the device lists merge by id with
    /// removals winning; sync keys up to this device's verified epoch that it
    /// lacks are added. Returns whether this vault's content changed.
    ///
    /// Only for copies that were verified ([`Vault::open_remote`]) or are
    /// this vault's own.
    pub fn merge(&mut self, remote: &Payload) -> Result<bool> {
        if remote.vault_id != self.payload.vault_id {
            return Err(Error::VaultMismatch);
        }
        let before = self.payload.clone();
        let vault_id = self.payload.vault_id;
        let theirs = remote_ops(vault_id, remote)?;
        let their_ids: BTreeSet<OpId> = theirs.iter().map(|o| o.id).collect();
        let mut ops = self.parsed()?;
        let mut pending = self.pending();
        let mine: BTreeSet<OpId> = ops.iter().map(|o| o.id).collect();
        ops.extend(theirs.into_iter().filter(|o| !mine.contains(&o.id)));
        let keep = log::retained(&ops);
        // M3: synced ops (not pending, not this device's unsent purges)
        // that the copy lacks and retention keeps.
        let missing = ops
            .iter()
            .filter(|o| mine.contains(&o.id) && !pending.contains(&o.id) && !o.is_purge())
            .filter(|o| !their_ids.contains(&o.id) && keep.contains(&o.id))
            .count();
        if missing > 0 {
            self.push_notice(format!("the synced copy was missing {}; restored", changes(missing)));
        }
        pending.retain(|id| !their_ids.contains(id));
        self.set_log(ops, pending);
        self.payload.repaired_from = self.payload.repaired_from.max(remote.repaired_from);
        self.merge_shared(remote);
        // Local-only results count too: set-aside records, notices, pending.
        Ok(missing > 0
            || !self.same_content(&before)
            || self.payload.pending != before.pending
            || self.payload.set_aside.len() != before.set_aside.len()
            || self.payload.notices != before.notices)
    }

    /// A: at an epoch advance, the log becomes the copy's ops plus this
    /// device's pending ops the copy lacks, re-issued against it (A1); every
    /// other op held here and absent from the copy is set aside (A2), except
    /// purges, which are written again from the new state when due.
    pub(crate) fn advance(&mut self, remote: &Payload) -> Result<()> {
        let vault_id = self.payload.vault_id;
        let theirs = remote_ops(vault_id, remote)?;
        let their_ids: BTreeSet<OpId> = theirs.iter().map(|o| o.id).collect();
        let pending = self.pending();
        let held = self.parsed()?;
        let mut new_log = theirs;
        let mut new_pending = BTreeSet::new();
        let mut aside = Vec::new();
        for op in held.iter().filter(|o| !their_ids.contains(&o.id)) {
            if pending.contains(&op.id) && op.body.device.is_nil() {
                // Converted from this device's format 3 state: kept as it is,
                // so format 3's order holds (a newer edit or deletion in the
                // copy wins), not re-issued over the copy.
                new_pending.insert(op.id);
                new_log.push(op.clone());
            } else if pending.contains(&op.id) {
                let values = log::Values(
                    op.body
                        .fields
                        .iter()
                        .map(|(k, f)| (k.clone(), f.value.clone()))
                        .collect(),
                );
                let again = log::new_op(
                    vault_id,
                    &new_log,
                    self.log_device(),
                    op.body.time,
                    op.body.entry,
                    values,
                )?;
                new_pending.insert(again.id);
                new_log.push(again);
            } else if !op.is_purge() {
                aside.push(op.clone());
            }
        }
        // Ops retention would drop anyway are not news.
        let mut probe = new_log.clone();
        probe.extend(aside.iter().cloned());
        let keep = log::retained(&probe);
        let now = now_ms() / 1000;
        let counted = aside.iter().filter(|o| keep.contains(&o.id)).count();
        for op in &aside {
            self.set_aside_op(op, "not part of the synced copy", now);
        }
        if counted > 0 {
            self.push_notice(format!(
                "{} not part of the synced copy {} set aside (`riegel sync status` lists them)",
                changes(counted),
                if counted == 1 { "was" } else { "were" }
            ));
        }
        self.set_log(new_log, new_pending);
        self.payload.repaired_from = remote.repaired_from;
        self.merge_shared(remote);
        Ok(())
    }

    /// Unknown top-level fields, device list and sync keys of a merge.
    fn merge_shared(&mut self, remote: &Payload) {
        let epoch = self.epoch();
        let Payload {
            devices,
            sync_keys,
            unknown,
            ..
        } = &mut self.payload;
        // Unknown top-level fields: only newer builds write them, so this
        // device's copy can only be stale; the remote value wins, and a field
        // the remote copy lacks is kept.
        for (k, v) in &remote.unknown.0 {
            if !k.starts_with(LOCAL_ONLY)
                && let Some(mut old) = unknown.0.insert(k.clone(), v.clone())
            {
                crate::unknown::wipe(&mut old);
            }
        }
        devices::merge(devices, &remote.devices);
        for k in &remote.sync_keys {
            if k.epoch <= epoch && !sync_keys.iter().any(|l| l.epoch == k.epoch) {
                sync_keys.push(k.clone());
            }
        }
        sync_keys.sort_by_key(|k| k.epoch);
    }

    /// Same ops, devices, sync keys (up to this device's epoch), repair mark
    /// and unknown top-level fields as `other`, in any order. The local-only
    /// fields are ignored; a format 3 copy is never the same.
    pub fn same_content(&self, other: &Payload) -> bool {
        let (ours, theirs) = (&self.payload, other);
        let epoch = self.epoch();
        let keys = |p: &Payload| -> Vec<(u64, String)> {
            let mut k: Vec<_> = p
                .sync_keys
                .iter()
                .filter(|k| k.epoch <= epoch)
                .map(|k| (k.epoch, k.key.0.clone()))
                .collect();
            k.sort();
            k
        };
        let ids = |p: &Payload| -> BTreeSet<OpId> { p.ops.iter().map(|t| log::op_id(p.vault_id, &t.0)).collect() };
        theirs.entries.is_empty()
            && theirs.tombstones.is_empty()
            && ours.shared_unknown().eq(theirs.shared_unknown())
            && ids(ours) == ids(theirs)
            && ours.repaired_from == theirs.repaired_from
            && devices::same(&ours.devices, &theirs.devices)
            && *Zeroizing::new(keys(ours)) == *Zeroizing::new(keys(theirs))
    }
}

fn parse_ops(vault_id: Uuid, texts: &[OpText]) -> Result<Vec<Op>> {
    texts.iter().map(|t| Op::parse(vault_id, t)).collect()
}

/// A copy's ops; a format 3 copy's entries and tombstones converted (not own).
pub(crate) fn remote_ops(vault_id: Uuid, remote: &Payload) -> Result<Vec<Op>> {
    let mut ops = parse_ops(vault_id, &remote.ops)?;
    let mut legacy = remote.clone();
    ops.extend(Vault::converted(vault_id, &mut legacy)?);
    let mut seen = BTreeSet::new();
    ops.retain(|o| seen.insert(o.id));
    Ok(ops)
}

/// A fresh random 256-bit key (a sync key).
pub fn new_key() -> VaultKey {
    Zeroizing::new(crypto::encryption::generate_key())
}

/// Unix milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn wrap_key(key: &VaultKey, password: &str, kdf: &KdfParams) -> Result<String> {
    seal(key, &*kdf.derive(password)?, KEY_AAD)
}

/// Encrypts the local key under a device-held key (e.g. derived from a
/// Windows Hello signature) for platform keystores that can't hold secrets.
pub fn seal_key(key: &VaultKey, device_key: &[u8; KEY_LENGTH]) -> Result<String> {
    seal(key, device_key, DEVICE_AAD)
}

pub fn open_key(sealed: &str, device_key: &[u8; KEY_LENGTH]) -> Result<VaultKey> {
    open(sealed, device_key, DEVICE_AAD)
}

fn seal(key: &VaultKey, kek: &[u8; KEY_LENGTH], aad: &[u8]) -> Result<String> {
    let encoded = Zeroizing::new(crypto::encryption::encode_key(key));
    Ok(crypto::encryption::encrypt_secret_with_aad(&encoded, kek, aad)?)
}

fn open(sealed: &str, kek: &[u8; KEY_LENGTH], aad: &[u8]) -> Result<VaultKey> {
    let encoded =
        Zeroizing::new(crypto::encryption::decrypt_secret_with_aad(sealed, kek, aad).map_err(|_| Error::Unlock)?);
    decode_key(&encoded).ok_or(Error::Unlock)
}

/// Base64 key → bytes. Decoded here rather than via
/// `crypto::encryption::parse_key`, whose intermediate buffer isn't wiped.
pub(crate) fn decode_key(encoded: &str) -> Option<VaultKey> {
    let bytes = Zeroizing::new(B64.decode(encoded.as_bytes()).ok()?);
    if bytes.len() != KEY_LENGTH {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
    key.copy_from_slice(&bytes);
    Some(key)
}

/// AES-256-GCM of `plaintext` under `key` with `aad`, base64; a ciphertext
/// that is not even well-formed is `Err(true)`, one that does not
/// authenticate `Err(false)`.
fn decrypt_checked(data: &str, key: &[u8; KEY_LENGTH], aad: &[u8]) -> std::result::Result<Zeroizing<String>, bool> {
    let raw = B64.decode(data.as_bytes()).map_err(|_| true)?;
    if raw.len() < NONCE_LENGTH + TAG_LENGTH {
        return Err(true);
    }
    crypto::encryption::decrypt_secret_with_aad(data, key, aad)
        .map(Zeroizing::new)
        .map_err(|_| false)
}
/// What a restore of entry `id` is checked against, worked out once for
/// all of its versions.
struct PlanState {
    id: Uuid,
    purged: bool,
    deleted: bool,
    /// Highest rev held per field of the entry.
    revs: BTreeMap<String, u64>,
}

impl PlanState {
    fn of(ops: &[Op], id: Uuid) -> Self {
        let mut revs: BTreeMap<String, u64> = BTreeMap::new();
        for o in ops.iter().filter(|o| o.body.entry == id) {
            for (k, f) in &o.body.fields {
                let r = revs.entry(k.clone()).or_default();
                *r = (*r).max(f.rev);
            }
        }
        Self {
            id,
            purged: log::purged(ops).contains_key(&id),
            deleted: log::is_deleted(ops, id),
            revs,
        }
    }

    /// The target entry and the values to write, or why not.
    fn plan(&self, source: &Op) -> Result<(Uuid, log::Values)> {
        // Every field of the change, nulls included (a removed URL stays
        // removed); refused when none of them has a value.
        let values = log::Values(
            source
                .body
                .fields
                .iter()
                .filter(|(k, _)| k.as_str() != log::PURGE && k.as_str() != log::DELETED)
                .map(|(k, f)| (k.clone(), f.value.clone()))
                .collect(),
        );
        if values.0.values().all(serde_json::Value::is_null) {
            return Err(Error::NothingToRestore);
        }
        if self.purged {
            return Ok((Uuid::new_v4(), values));
        }
        if self.deleted {
            return Err(Error::NothingToRestore);
        }
        // A field that can't take another edit refuses the whole restore.
        if let Some(k) = values
            .0
            .keys()
            .find(|k| self.revs.get(*k).copied().unwrap_or(0) + 1 > log::MAX_REV)
        {
            return Err(Error::RevLimit(k.clone()));
        }
        Ok((self.id, values))
    }
}

/// "1 change", "3 changes".
fn changes(n: usize) -> String {
    if n == 1 {
        "1 change".into()
    } else {
        format!("{n} changes")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams::with_costs(8, 1, 1)
    }

    fn sample() -> EntryInput {
        EntryInput {
            name: "Example".into(),
            url: Some("https://example.com".into()),
            username: "me".into(),
            password: "hunter2".into(),
            notes: String::new(),
            match_mode: MatchMode::Domain,
            otp: None,
        }
    }

    /// A version is found by the hash of its stored text and only that op is
    /// parsed: a damaged one says so instead of "no such version".
    #[test]
    fn version_value_parses_only_the_match() {
        let mut a = Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap();
        let id = a.add(crate::EntryInput::default()).id;
        let good = a.history(id).unwrap()[0].op;
        let bad = log::OpText("not an op".into());
        let bad_id = log::op_id(a.vault_id(), &bad.0);
        a.payload.set_aside.push(SetAside {
            op: bad,
            reason: "test".into(),
            at: 1,
        });
        assert!(
            a.version_value(id, good, "name").unwrap().is_some(),
            "a damaged other op is not parsed"
        );
        assert!(!matches!(
            a.version_value(id, bad_id, "name"),
            Ok(_) | Err(Error::NoSuchVersion)
        ));
        assert!(matches!(
            a.version_value(id, [9; 16], "name"),
            Err(Error::NoSuchVersion)
        ));
    }

    #[test]
    fn notices_are_acknowledged_one_at_a_time() {
        let mut a = Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap();
        // Two notices with the same text stay apart.
        for t in ["x", "y", "x"] {
            a.push_notice(t.into());
        }
        let second_x = a.notices()[2].id;
        assert!(a.remove_notice(second_x));
        assert_eq!(
            a.notices().iter().map(|n| n.text.as_str()).collect::<Vec<_>>(),
            ["x", "y"]
        );
        assert!(!a.remove_notice(second_x), "already dismissed");

        // The file stays what 65016a4 reads: `notices` a list of strings,
        // the ids in `local_notice_ids`, which its payload (same fields, an
        // unknown-fields map flattened in) keeps as an unknown field.
        let mut json = serde_json::to_value(&a.payload).unwrap();
        assert_eq!(json["notices"], serde_json::json!(["x", "y"]));
        assert_eq!(json["local_notice_ids"].as_array().unwrap().len(), 2);
        assert!(a.shared_payload().notice_ids.is_empty(), "never uploaded");
        // That build adds a notice (it doesn't know the ids): lengths differ.
        json["notices"].as_array_mut().unwrap().push("z".into());
        let load = |j: &serde_json::Value| -> Payload { serde_json::from_value(j.clone()).unwrap() };
        let mut b = Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap();
        b.payload = load(&json);
        let shown = b.notices();
        assert_eq!(shown.len(), 3);
        // The same ids on the next load, before anything was stored...
        let mut c = Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap();
        c.payload = load(&json);
        assert_eq!(c.notices(), shown);
        // ...so the id shown acknowledges its notice, and the rest's ids are stored.
        assert!(c.remove_notice(shown[2].id));
        assert_eq!(
            c.payload.notice_ids.iter().map(|s| s.id).collect::<Vec<_>>(),
            [shown[0].id, shown[1].id]
        );
        assert!(!c.remove_notice(Uuid::new_v4()), "unknown id: already dismissed");

        // That build clears notice A, then a sync records B: the lengths
        // match again, but A's stored id doesn't belong to B.
        let mut d = Vault::create("m", KdfParams::with_costs(8, 1, 1)).unwrap();
        d.push_notice("A".into());
        let a_id = d.notices()[0].id;
        let mut json = serde_json::to_value(&d.payload).unwrap();
        json["notices"] = serde_json::json!(["B"]);
        d.payload = load(&json);
        let b = d.notices();
        assert_ne!(b[0].id, a_id);
        assert!(!d.remove_notice(a_id), "a stale id is a no-op");
        assert_eq!(d.notices(), b, "B stays");
    }

    #[test]
    fn round_trips_through_disk_with_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");

        let mut vault = Vault::create("master", fast_kdf()).unwrap();
        let id = vault.add(sample()).id;
        vault.to_file().unwrap().save(&path).unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("hunter2"), "plaintext leaked to disk");

        let vault = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "master").unwrap();
        assert_eq!(vault.get(id).unwrap().password, "hunter2");
    }

    #[test]
    fn wrong_password_fails() {
        let file = Vault::create("master", fast_kdf()).unwrap().to_file().unwrap();
        assert!(matches!(Vault::unlock_with_password(&file, "nope"), Err(Error::Unlock)));
    }

    #[test]
    fn unlocks_with_raw_key() {
        let mut vault = Vault::create("master", fast_kdf()).unwrap();
        vault.add(sample());
        let file = vault.to_file().unwrap();
        let unlocked = Vault::unlock_with_key(&file, vault.key().clone()).unwrap();
        assert_eq!(unlocked.entries().len(), 1);

        let wrong = Zeroizing::new([7u8; KEY_LENGTH]);
        assert!(matches!(Vault::unlock_with_key(&file, wrong), Err(Error::Unlock)));
    }

    #[test]
    fn change_password_keeps_key() {
        let mut vault = Vault::create("old", fast_kdf()).unwrap();
        vault.change_password("new", fast_kdf()).unwrap();
        let file = vault.to_file().unwrap();
        assert!(Vault::unlock_with_password(&file, "old").is_err());
        let unlocked = Vault::unlock_with_password(&file, "new").unwrap();
        assert_eq!(unlocked.key(), vault.key());
    }

    #[test]
    fn swapped_ciphertexts_are_rejected() {
        // AAD separates key and data blobs: one can't stand in for the other.
        let mut file = Vault::create("master", fast_kdf()).unwrap().to_file().unwrap();
        std::mem::swap(&mut file.wrapped_key, &mut file.data);
        assert!(Vault::unlock_with_password(&file, "master").is_err());
    }

    #[test]
    fn device_sealed_key_round_trips_and_is_domain_separated() {
        let vault = Vault::create("m", fast_kdf()).unwrap();
        let device = [3u8; KEY_LENGTH];
        let sealed = seal_key(vault.key(), &device).unwrap();
        assert_eq!(open_key(&sealed, &device).unwrap(), *vault.key());
        assert!(open_key(&sealed, &[4u8; KEY_LENGTH]).is_err());
        // A device-sealed blob can't be used as the password-wrapped key.
        assert!(open(&sealed, &device, KEY_AAD).is_err());
    }

    #[test]
    fn exact_host_matches_come_first() {
        let mut vault = Vault::create("m", fast_kdf()).unwrap();
        vault.add(sample()); // example.com, domain mode
        let mut app = sample();
        app.url = Some("https://app.example.com".into());
        let app_id = vault.add(app).id;

        let found = vault.matching("https://app.example.com");
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, app_id);

        vault.set_match_mode(app_id, MatchMode::Exact).unwrap();
        assert_eq!(vault.matching("https://eu.app.example.com").len(), 1);
    }

    #[test]
    fn update_keeps_id() {
        let mut vault = Vault::create("m", fast_kdf()).unwrap();
        let id = vault.add(sample()).id;
        let mut changed = sample();
        changed.password = "new".into();
        vault.update(id, changed).unwrap();
        assert_eq!(vault.get(id).unwrap().password, "new");
        assert!(matches!(vault.update(Uuid::new_v4(), sample()), Err(Error::NotFound)));
    }

    #[test]
    fn rejects_empty_password_and_hostile_kdf_params() {
        assert!(matches!(Vault::create("", fast_kdf()), Err(Error::EmptyPassword)));
        let mut vault = Vault::create("m", fast_kdf()).unwrap();
        assert!(matches!(
            vault.change_password("", fast_kdf()),
            Err(Error::EmptyPassword)
        ));

        let mut file = vault.to_file().unwrap();
        file.kdf.m_cost = u32::MAX;
        assert!(matches!(
            Vault::unlock_with_password(&file, "m"),
            Err(Error::InvalidFile(_))
        ));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        file.save(&path).unwrap();
        assert!(matches!(VaultFile::load(&path), Err(Error::InvalidFile(_))));
    }

    #[test]
    fn concurrent_locked_writers_do_not_lose_updates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let vault = Vault::create("m", fast_kdf()).unwrap();
        vault.to_file().unwrap().save(&path).unwrap();
        let key = vault.key().clone();

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (path, key) = (path.clone(), key.clone());
                std::thread::spawn(move || {
                    let _lock = VaultFile::lock(&path).unwrap();
                    let mut v = Vault::unlock_with_key(&VaultFile::load(&path).unwrap(), key).unwrap();
                    v.add(sample());
                    v.to_file().unwrap().save(&path).unwrap();
                })
            })
            .collect();
        threads.into_iter().for_each(|t| t.join().unwrap());

        let v = Vault::unlock_with_key(&VaultFile::load(&path).unwrap(), key).unwrap();
        assert_eq!(v.entries().len(), 8);
        let stray: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(stray.len(), 2, "only vault + lock file expected: {stray:?}");
    }

    #[test]
    fn lock_file_keeps_the_legacy_name_older_builds_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        assert_eq!(side_file(&path, "lock"), dir.path().join("vault.lock"));
        let _ours = VaultFile::lock(&path).unwrap();
        // What an older build opens: it must wait for us.
        let theirs = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("vault.lock"))
            .unwrap();
        assert!(matches!(theirs.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
    }

    /// A vault reached through a symlink: saved through it (the link stays),
    /// and locked next to the target whichever name a process uses.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_vault_keeps_its_link_and_shares_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        let target = dir.path().join("real/vault.json");
        let link = dir.path().join("link.json");
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        v.to_file().unwrap().save(&target).unwrap();
        std::os::unix::fs::symlink("real/vault.json", &link).unwrap();

        v.add(named("through the link"));
        v.to_file().unwrap().save(&link).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        let back = Vault::unlock_with_password(&VaultFile::load(&target).unwrap(), "m").unwrap();
        assert_eq!(names(&back), ["through the link"]);

        let real_lock = target.canonicalize().unwrap().with_extension("lock");
        assert_eq!(side_file(&link, "lock"), real_lock);
        assert_eq!(side_file(&link, "sync-lock"), real_lock.with_extension("sync-lock"));
        let _ours = VaultFile::lock(&link).unwrap();
        let theirs = std::fs::OpenOptions::new().write(true).open(&real_lock).unwrap();
        assert!(matches!(theirs.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
    }

    #[test]
    fn lock_file_is_never_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.lock");
        let vault = Vault::create("m", fast_kdf()).unwrap();
        vault.to_file().unwrap().save(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let lock = VaultFile::lock(&path).unwrap();
        assert!(dir.path().join("x.lock.lock").exists());
        drop(lock);
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn lock_name_changes_case_only_where_the_file_system_ignores_case() {
        let dir = tempfile::tempdir().unwrap();
        let insensitive = case_insensitive_dir(dir.path());
        // `x.LOCK`, `x.Sync-Lock`: the legacy names differ only by case.
        for (vault, ext) in [("x.LOCK", "lock"), ("x.Sync-Lock", "sync-lock")] {
            let path = dir.path().join(vault);
            let expected = if insensitive {
                dir.path().join(format!("{vault}.{ext}"))
            } else {
                path.with_extension(ext)
            };
            // Before the vault exists and after.
            assert_eq!(side_file(&path, ext), expected, "{vault}, insensitive: {insensitive}");
            std::fs::write(&path, b"vault").unwrap();
            assert_eq!(side_file(&path, ext), expected, "{vault}, insensitive: {insensitive}");
        }
        // Where an older build's lock file exists next to the vault as a
        // separate file, that one is used (only possible case-sensitively).
        if !insensitive {
            let path = dir.path().join("work.LOCK");
            std::fs::write(dir.path().join("work.lock"), b"").unwrap();
            assert_eq!(side_file(&path, "lock"), dir.path().join("work.lock"));
        }
        eprintln!("test file system ignores case: {insensitive}");
    }

    #[test]
    fn rotate_key_invalidates_old_key() {
        let mut vault = Vault::create("m", fast_kdf()).unwrap();
        let id = vault.add(sample()).id;
        let old_key = vault.key().clone();
        assert!(matches!(vault.rotate_key("wrong", fast_kdf()), Err(Error::Unlock)));
        vault.rotate_key("m", fast_kdf()).unwrap();

        let file = vault.to_file().unwrap();
        assert_ne!(**vault.key(), *old_key);
        assert!(Vault::unlock_with_key(&file, old_key).is_err());
        let reopened = Vault::unlock_with_password(&file, "m").unwrap();
        assert_eq!(reopened.get(id).unwrap().password, "hunter2");
    }

    #[test]
    fn matching_and_remove() {
        let mut vault = Vault::create("m", fast_kdf()).unwrap();
        let id = vault.add(sample()).id;
        assert_eq!(vault.matching("https://login.example.com").len(), 1);
        assert_eq!(vault.matching("https://other.com").len(), 0);
        vault.remove(id).unwrap();
        assert!(matches!(vault.get(id), Err(Error::NotFound)));
    }

    /// A version 1 file written by the pre-sync code (fast KDF, password "master").
    const V1_FIXTURE: &str = r#"{"version":1,"kdf":{"salt":"C9+9GsSJrnUlTRTYprGJoptHreR0KUNcPhh3rSF139o=","m_cost":8,"t_cost":1,"p_cost":1},"wrapped_key":"8t0B2a2wXg9+xzHOZJzgdhLUi1n7ZlvccOKYiMbBvKORrf8180x8uvgOe5OCynsvIeq8jF0zMXh+dHbCWAqaEg58SH4aD2Xn","data":"o6knGp/rX43j24dEXhxhf8iCVDgm81DkvzHSAt+lxaTXxcBk1DgqPknUzzRiQDzZaSFq0tOTqaOKpd3PdLWFWyeZLEOylAlo0gHE5InwKqkmYifKfCCM8VkYe7m1aQRhaZCUBvKqg5DcxXBQYCx+MHK895UpCyDvI9AGdzHN/cKlRw7UBL3Wtn52MNJvw9gNlFKEGW+PZ/6r3aQTvd/7qaQwmpZGrOveQdJUyciZPAWUASC6zwlN+W4BDoERpN1Q"}"#;

    #[test]
    fn migrates_version_1_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        std::fs::write(&path, V1_FIXTURE).unwrap();
        let v1 = VaultFile::load(&path).unwrap();
        let vault = Vault::unlock_with_password(&v1, "master").unwrap();
        let e = &vault.entries()[0];
        assert_eq!(
            (e.name.as_str(), e.password.as_str(), e.notes.as_str()),
            ("Example", "hunter2", "old")
        );
        assert_eq!((e.match_mode, e.updated_at), (MatchMode::Exact, 0));
        assert!(vault.deleted().unwrap().is_empty() && vault.sync_config().is_none());
        assert!(!vault.vault_id().is_nil());

        // Saved as the current version, even after a key-only (biometric)
        // unlock, and the master password still opens it.
        let by_key = Vault::unlock_with_key(&v1, vault.key().clone()).unwrap();
        by_key.to_file().unwrap().save(&path).unwrap();
        let v3 = VaultFile::load(&path).unwrap();
        assert_eq!(v3.version, VERSION);
        let reopened = Vault::unlock_with_password(&v3, "master").unwrap();
        assert_eq!(reopened.entries()[0].password, "hunter2");
        assert_eq!(reopened.vault_id(), by_key.vault_id());

        let mut future = v3.clone();
        future.version = VERSION + 1;
        future.save(&path).unwrap();
        assert!(matches!(VaultFile::load(&path), Err(Error::Version(v)) if v == VERSION + 1));
    }

    /// Version 2 files written by the build before per-device keys (fast
    /// KDF, password "master"): a vault without sync, and one synced whose
    /// key rotation was not uploaded yet (it keeps `previous_key`).
    pub(crate) const V2_PLAIN: &str = r#"{"version":2,"kdf":{"salt":"bXRp264FuLsG3jnOk0OCaj1uU1zRXurgKRfS0VHJdSQ=","m_cost":8,"t_cost":1,"p_cost":1},"wrapped_key":"hfF7W2ExdJwi7wBdNIKkEjc+oMLuIxJ98M7iUGPArC22282tF0wEyHksXooMweFOLBFfDmW9uN3NxHPFC4G+GK1gFUTXAOOm","data":"Z6sWA1vGaFn7PyvPVBrfJyenM3NEUq5Ik9RU0AyaJqkDZ2zGD9dbCHJW7Y3p54dUosdE/4p9ddB2Nhid5mscCRIrZsEgqTJrr8s6cSzGXNXl1U9oVDWhIwy5VP3KOoWY9bZnf7/GL1l15/lKEr1JhWPQ3Ck5KLW8SYq/vUrRCthGxMteRN7HbQW3/bgv9+QDf+mLbebJHiIYGTfgX3JytfXzAQpP00WgUFEibQve6Z5DKyVBWMhaB4LrjHk1Wh0NQ9g5rjoIa0UXCskOHu1D7lLRB2XQGZfxxWmy3r0Mt6x1QqYKIo2Rj2WqCijvuU3aROPGzlMuraCGwinnbYb8qbZVp6/Zzm1F0ONyWsEY7cRnHsP70tsUj08MFrIyaHQefvUBJiAv98giBzOxmf9WKWcERA=="}"#;
    pub(crate) const V2_ROTATED_LOCAL: &str = r#"{"version":2,"kdf":{"salt":"5GcappfhhRDRFIIGLEcuYgzW0oi2vz3oXYVF4ryDHQI=","m_cost":8,"t_cost":1,"p_cost":1},"wrapped_key":"dOaUKXX3UqjDGOVWw+0fHXLIdyPHBk7HV/kq1PqlIZhhuKIyOGeVy4ImQOmd37U/bBGSW08rzZD9HxKGd2gI/HbUl2TnZ50+","data":"E1M9OL3+g0GhbhfxZ1BzGBz+P31AVZ7GhrYz8BYjTN9kceRuzQYWJ0RkLr6iJCFt9LNnbnJTSoT7BGFzzoBzWAcullUggd6x9n/2BppZttRoRnF3qr15VQzNySenK6UCsYAlgCdWz8BjfTwu8zX9vntFOYi3GEqOoFVzWY7tPJq5X1uRAkmLzJkRiy8psBHsMMWxfpFvMGFrZMHztEn09ha83gCuDGWxXhtZXzwqhusPI9Iin/UDbtzFA0mJQbSI70F3OGWSAvQu0xtYWGL29ZWZjMg9somKLpqEzD8bcVeabREF+Sz5mwRPeXWoge11WDJTFZ8A29/vG8WkQcsTEUaEv8/9Y+tedBtAIfySBwbU50QirmXT1Ko+ya0sD5LtzkEWWpAOh6A1nhorJY5uVgIcqJvqRvWvdijzNXlSUCaFwgHxsiOTVtbNjoh6qYUAGYqPWrnXFc+itxJjwsNfQFOhFVerbH55U4y7h8NjZdCYjbZ9z2foEisBxxXsfhxTgapIdCauniFvZsllKLhPWLPs1OmriwJ3dWlP1jyCGww6tCRpNeizG1pNHZCnmwF9fX/93Mu7kNLa9yAhfdOZtbMIdo/dwHRvvjxp76TOmO65+OT6ZCGyZITszO8FgIhqnkNs8XvYCnpTfKiCr3sTHa+os6Ol4H2a5taIa/Ud3piGaxNX6hdYFjs="}"#;

    #[test]
    fn migrates_version_2_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        std::fs::write(&path, V2_PLAIN).unwrap();
        let file = VaultFile::load(&path).unwrap();
        assert_eq!(file.version, 2);
        let vault = Vault::unlock_with_password(&file, "master").unwrap();
        assert_eq!(vault.entries()[0].name, "Example");
        assert_eq!(vault.membership(), Membership::Off);
        assert!(vault.payload.legacy_keys.is_empty());
        vault.to_file().unwrap().save(&path).unwrap();
        let v3 = VaultFile::load(&path).unwrap();
        assert_eq!(v3.version, VERSION);
        assert_eq!(
            Vault::unlock_with_password(&v3, "master").unwrap().entries()[0].name,
            "Example"
        );

        // A synced v2 vault: its key (and the one before an unfinished
        // rotation) are remembered as the v2 sync keys, never uploaded.
        std::fs::write(&path, V2_ROTATED_LOCAL).unwrap();
        let synced = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "master").unwrap();
        assert_eq!(synced.membership(), Membership::Legacy);
        assert_eq!(synced.payload.legacy_keys.len(), 2);
        assert_eq!(*synced.payload.legacy_keys[0].decode().unwrap(), **synced.key());
        assert!(synced.payload.previous_key.is_none());
        synced.to_file().unwrap().save(&path).unwrap();
        let reloaded = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "master").unwrap();
        assert_eq!(reloaded.payload.legacy_keys.len(), 2);
        let json = serde_json::to_string(&reloaded.payload.shared(0)).unwrap();
        assert!(!json.contains("legacy_keys") && !json.contains(&reloaded.payload.legacy_keys[1].0));
    }

    #[test]
    fn rotate_key_is_local_and_keeps_the_sync_state() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let (secret, public) = crate::kem::generate();
        v.set_sync_config(Some(remote::tests::config()));
        let me = remote::tests::device("Mac", &public);
        let sync_key = Zeroizing::new([5u8; KEY_LENGTH]);
        v.begin_sync(me, &secret, &sync_key);
        let before = v.to_remote().unwrap();
        v.rotate_key("m", fast_kdf()).unwrap();
        assert_eq!(v.epoch(), 1);
        assert_eq!(v.sync_key(1).as_deref(), Some(&*sync_key));
        // Still opens (and is accepted by) the copy made before.
        assert!(v.open_remote(&before).is_ok());
    }

    /// Pending pairing offers never leave the device, survive a save, and
    /// are forgotten when the bucket changes or sync is turned off.
    #[test]
    fn pending_offers_stay_home_and_belong_to_one_bucket() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let config = remote::tests::config();
        v.set_sync_config(Some(config.clone()));
        let offer = PendingOffer {
            id: Uuid::new_v4(),
            expires_at: 7,
            ..Default::default()
        };
        v.add_pending_offer(offer);
        let json = serde_json::to_string(&v.shared_payload()).unwrap();
        assert!(!json.contains(&offer.id.to_string()), "not uploaded");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        v.to_file().unwrap().save(&path).unwrap();
        let mut v = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "m").unwrap();
        assert_eq!(v.pending_offers(), [offer]);
        // New credentials for the same place: kept.
        let mut rekeyed = config.clone();
        rekeyed.secret_access_key = "other".into();
        v.set_sync_config(Some(rekeyed));
        assert_eq!(v.pending_offers(), [offer]);
        // Another bucket: forgotten.
        let mut elsewhere = config.clone();
        elsewhere.bucket = "elsewhere".into();
        v.set_sync_config(Some(elsewhere));
        assert!(v.pending_offers().is_empty());
        v.set_sync_config(Some(config));
        v.add_pending_offer(offer);
        v.leave_sync();
        assert!(v.pending_offers().is_empty());
    }

    /// Another device's copy of `v` (same key and vault id).
    fn copy(v: &Vault) -> Vault {
        Vault::unlock_with_key(&v.to_file().unwrap(), v.key().clone()).unwrap()
    }

    #[test]
    fn synced_delete_and_restore_together_revoke_both_agent_modes() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "github_pat_fixture".into();
        let proxy = v.add(entry).id;
        let env = v.add(sample()).id;
        v.set_agent_access(proxy, AgentAccess::ProxyOnly).unwrap();
        v.bind_github_issues(proxy, "acme/shop").unwrap();
        v.set_agent_access(env, AgentAccess::Environment).unwrap();
        let mut remote = copy(&v);
        for id in [proxy, env] {
            remote.remove(id).unwrap();
            remote.undelete(id).unwrap();
        }
        let payload = remote.shared_payload();
        for advance in [false, true] {
            let mut local = copy(&v);
            if advance {
                local.advance(&payload).unwrap();
            } else {
                local.merge(&payload).unwrap();
            }
            assert_eq!(local.agent_access(proxy), AgentAccess::ProxyOnly);
            assert_eq!(local.github_repository(proxy), None);
            assert_eq!(local.agent_access(env), AgentAccess::Off);
            local.bind_github_issues(proxy, "acme/shop").unwrap();
            local.set_agent_access(env, AgentAccess::Environment).unwrap();
            local.merge(&payload).unwrap();
            assert_eq!(local.github_repository(proxy), Some("acme/shop"));
            assert_eq!(local.agent_access(env), AgentAccess::Environment);
        }
    }

    #[test]
    fn multiple_gets_stay_local_and_can_be_revoked_independently() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "fixture_bearer".into();
        let id = v.add(entry.clone()).id;
        let other = v.add(entry.clone()).id;
        for key in [id, other] {
            v.set_agent_access(key, AgentAccess::ProxyOnly).unwrap();
        }
        let host = "api.cloudflare.com";
        let verify = "/client/v4/user/tokens/verify";
        let zones = "/client/v4/zones";
        v.bind_http_get(id, host, verify, "success, result.status").unwrap();
        let mut v = copy(&v);
        assert_eq!(
            v.http_policies(id).next().unwrap().preset(),
            Some(Preset::CloudflareVerify)
        );
        assert!(v.http_get_token(host, zones).is_err());
        v.bind_preset(id, &Preset::CloudflareZones).unwrap();
        assert!(v.bind_http_get(id, "other.example.com", "/", "id").is_err());
        assert!(v.bind_http_get(id, host, zones, "secret").is_err());
        assert!(v.bind_preset(other, &Preset::CloudflareZones).is_err());
        let mut v = copy(&v);
        assert_eq!(v.http_policies(id).count(), 2);
        assert_eq!(
            v.http_get_token(host, zones).unwrap().0.fields,
            ["success", "result[].name"]
        );
        assert!(
            !serde_json::to_string(&v.shared_payload())
                .unwrap()
                .contains("local_http")
        );
        let mut remote = copy(&v);
        remote.remove(id).unwrap();
        remote.undelete(id).unwrap();
        let mut merged = copy(&v);
        merged.merge(&remote.shared_payload()).unwrap();
        assert_eq!(merged.http_policies(id).count(), 0);
        v.remove_http_get(id, verify);
        let mut v = copy(&v);
        assert!(v.http_get_token(host, verify).is_err());
        assert!(v.http_get_token(host, zones).is_ok());
        v.bind_preset(id, &Preset::CloudflareVerify).unwrap();
        v.remove_http_get(id, verify);
        assert_eq!(v.http_policies(id).count(), 1);
        v.bind_preset(id, &Preset::CloudflareVerify).unwrap();
        let mut disabled = copy(&v);
        disabled.set_agent_access(id, AgentAccess::Off).unwrap();
        disabled.set_agent_access(id, AgentAccess::ProxyOnly).unwrap();
        assert_eq!(disabled.http_policies(id).count(), 0);
        entry.password = "rotated_token".into();
        v.update(id, entry).unwrap();
        assert_eq!(v.http_policies(id).count(), 0);
        assert_eq!(v.agent_access(id), AgentAccess::ProxyOnly);
    }

    #[test]
    fn discovery_only_lists_usable_templates_without_private_targets() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "github_pat_fixture".into();
        let gh = v.add(entry.clone()).id;
        let cf = v.add(entry.clone()).id;
        let custom = v.add(entry).id;
        for id in [gh, cf, custom] {
            v.set_agent_access(id, AgentAccess::ProxyOnly).unwrap();
        }
        assert!(v.capabilities().is_empty());
        v.bind_preset(gh, &Preset::GithubRepo("private/repo".into())).unwrap();
        v.bind_github_issues(gh, "private/repo").unwrap();
        v.bind_preset(cf, &Preset::CloudflareVerify).unwrap();
        v.bind_preset(cf, &Preset::CloudflareZones).unwrap();
        for path in ["/private", "/other"] {
            v.bind_http_get(custom, "private.example.com", path, "account").unwrap();
        }
        assert_eq!(
            v.capabilities(),
            BTreeSet::from([
                "riegel request HOST GET /exact/path",
                "riegel request cloudflare verify",
                "riegel request cloudflare zones list",
                "riegel request github issue get OWNER/REPO NUMBER",
                "riegel request github repo get OWNER/REPO",
            ])
        );
        v.clear_proxy_binding(gh).unwrap();
        v.set_agent_access(cf, AgentAccess::Environment).unwrap();
        v.remove(custom).unwrap();
        assert!(v.capabilities().is_empty());
    }

    #[test]
    fn github_actions_need_separate_grants_and_expire_on_rotation() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "github_pat_fixture".into();
        let id = v.add(entry.clone()).id;
        v.set_agent_access(id, AgentAccess::ProxyOnly).unwrap();
        let repo = "acme/shop";
        let details = Preset::GithubRepo(repo.into());
        assert!(v.bind_preset(id, &Preset::GithubRepo("a/b/extra".into())).is_err());
        v.bind_preset(id, &details).unwrap();
        assert!(v.github_issues_token(repo).is_err());
        v.bind_github_issues(id, repo).unwrap();
        let mut v = copy(&v);
        assert!(v.github_issues_token(repo).is_ok());
        assert!(v.http_get_token("api.github.com", "/repos/acme/shop").is_ok());
        v.remove_http_get(id, "/repos/acme/shop");
        assert!(v.github_issues_token(repo).is_ok());
        v.bind_preset(id, &details).unwrap();
        v.clear_github_issues(id);
        assert!(v.github_issues_token(repo).is_err());
        assert!(v.http_get_token("api.github.com", "/repos/acme/shop").is_ok());
        v.bind_github_issues(id, repo).unwrap();
        entry.password = "github_pat_rotated".into();
        v.update(id, entry).unwrap();
        assert!(v.github_issues_token(repo).is_err());
        assert_eq!(v.http_policies(id).count(), 0);
    }

    #[test]
    fn http_policy_is_exact_local_and_revoked_with_the_token() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "github_pat_fixture".into();
        let id = v.add(entry.clone()).id;
        let other = v.add(entry.clone()).id;
        let mut remote = copy(&v);
        let bind = |v: &mut Vault, id| v.bind_http_get(id, "api.example.com", "/v1/items", "items[].name");
        assert!(bind(&mut v, id).is_err());
        v.set_agent_access(id, AgentAccess::ProxyOnly).unwrap();
        v.bind_github_issues(id, "acme/shop").unwrap();
        bind(&mut v, id).unwrap();
        v.set_agent_access(other, AgentAccess::ProxyOnly).unwrap();
        assert!(bind(&mut v, other).is_err());
        let mut v = copy(&v);
        assert!(v.github_issues_token("acme/shop").is_err());
        assert_eq!(v.agent_access(id), AgentAccess::ProxyOnly);
        assert_eq!(
            v.http_get_token("api.example.com", "/v1/items").unwrap().1,
            "github_pat_fixture"
        );
        assert!(v.http_get_token("other.example.com", "/v1/items").is_err());
        assert!(v.http_get_token("api.example.com", "/v1/items/1").is_err());
        assert!(
            serde_json::to_value(v.shared_payload())
                .unwrap()
                .get("local_http_get")
                .is_none()
        );
        remote.merge(&v.shared_payload()).unwrap();
        assert!(remote.http_policies(id).next().is_none());
        remote.remove(id).unwrap();
        remote.undelete(id).unwrap();
        v.merge(&remote.shared_payload()).unwrap();
        assert!(v.http_policies(id).next().is_none());
        bind(&mut v, id).unwrap();
        v.bind_github_issues(id, "acme/shop").unwrap();
        assert!(v.http_policies(id).next().is_none());
        bind(&mut v, id).unwrap();
        entry.password = "changed_token".into();
        v.update(id, entry).unwrap();
        assert!(v.http_policies(id).next().is_none());
        assert_eq!(v.agent_access(id), AgentAccess::ProxyOnly);
        bind(&mut v, id).unwrap();
        v.clear_proxy_binding(id).unwrap();
        assert_eq!(v.agent_access(id), AgentAccess::ProxyOnly);
        assert!(v.http_policies(id).next().is_none());
        bind(&mut v, id).unwrap();
        v.set_agent_access(id, AgentAccess::Environment).unwrap();
        assert!(v.http_policies(id).next().is_none());
    }

    #[test]
    fn proxy_binding_is_local_exclusive_and_revoked_by_deletion() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let mut entry = sample();
        entry.password = "github_pat_fixture".into();
        let id = v.add(entry.clone()).id;
        let other = v.add(entry).id;
        let mut remote = copy(&v);
        v.set_agent_access(id, AgentAccess::Environment).unwrap();
        assert!(v.bind_github_issues(id, "acme/shop").is_err());
        v.set_agent_access(id, AgentAccess::ProxyOnly).unwrap();
        assert!(v.bind_github_issues(id, "../shop").is_err());
        v.bind_github_issues(id, "acme/shop").unwrap();
        v.set_agent_access(other, AgentAccess::ProxyOnly).unwrap();
        assert!(v.bind_github_issues(other, "ACME/shop").is_err());
        let mut v = copy(&v);
        assert_eq!(v.github_issues_token("Acme/shop").unwrap(), "github_pat_fixture");
        assert!(v.matching("https://example.com").is_empty());
        assert!(
            serde_json::to_value(v.shared_payload())
                .unwrap()
                .get("local_github_issues")
                .is_none()
        );
        remote.merge(&v.payload).unwrap();
        assert_eq!(remote.agent_access(id), AgentAccess::Off);
        assert!(remote.github_issues_token("acme/shop").is_err());
        remote.remove(id).unwrap();
        v.merge(&remote.shared_payload()).unwrap();
        assert_eq!(v.agent_access(id), AgentAccess::ProxyOnly);
        v.undelete(id).unwrap();
        assert!(v.github_issues_token("acme/shop").is_err());
        v.bind_github_issues(id, "acme/shop").unwrap();
        v.update(id, sample()).unwrap();
        assert!(v.github_issues_token("acme/shop").is_err());
        assert!(v.bind_github_issues(id, "acme/shop").is_err());
        v.set_agent_access(id, AgentAccess::Off).unwrap();
        assert_eq!(v.github_repository(id), None);
    }

    #[test]
    fn agent_access_is_local_opt_in_and_does_not_survive_deletion() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let id = v.add(sample()).id;
        let mut other = copy(&v);
        assert_eq!(other.agent_access(id), AgentAccess::Off);
        v.set_agent_access(id, AgentAccess::Environment).unwrap();
        let mut v = copy(&v);
        assert_eq!(v.agent_access(id), AgentAccess::Environment);
        assert!(
            serde_json::to_value(v.shared_payload())
                .unwrap()
                .get("local_agent_access")
                .is_none()
        );
        other.merge(&v.payload).unwrap();
        assert_eq!(other.agent_access(id), AgentAccess::Off);
        v.set_agent_access(id, AgentAccess::Off).unwrap();
        assert_eq!(copy(&v).agent_access(id), AgentAccess::Off);
        v.set_agent_access(id, AgentAccess::Environment).unwrap();
        other.remove(id).unwrap();
        v.merge(&other.shared_payload()).unwrap();
        v.undelete(id).unwrap();
        assert_eq!(v.agent_access(id), AgentAccess::Off);
        v.set_agent_access(id, AgentAccess::Environment).unwrap();
        v.remove(id).unwrap();
        v.undelete(id).unwrap();
        assert_eq!(v.agent_access(id), AgentAccess::Off);
    }

    fn named(name: &str) -> EntryInput {
        let mut input = sample();
        input.name = name.into();
        input
    }

    /// Two diverged copies: A edits one entry and adds one; B edits another,
    /// deletes a third and adds one.
    fn diverged() -> (Vault, Vault) {
        let mut a = Vault::create("m", fast_kdf()).unwrap();
        let ids: Vec<_> = ["one", "two", "three"].iter().map(|n| a.add(named(n)).id).collect();
        let mut b = copy(&a);
        a.update(ids[0], named("one by a")).unwrap();
        a.add(named("new on a"));
        b.update(ids[1], named("two by b")).unwrap();
        b.remove(ids[2]).unwrap();
        b.add(named("new on b"));
        (a, b)
    }

    fn names(v: &Vault) -> Vec<String> {
        v.entries().iter().map(|e| e.name.clone()).collect()
    }

    /// A vault saved at `dir/<name>.json` with one entry called `name`.
    fn saved(dir: &Path, name: &str) -> (PathBuf, Vault) {
        let path = dir.join(format!("{name}.json"));
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        v.add(named(name));
        v.to_file().unwrap().save(&path).unwrap();
        (path, v)
    }

    #[test]
    fn links_round_trip_and_stay_on_this_device() {
        let dir = tempfile::tempdir().unwrap();
        let (a_path, mut a) = saved(dir.path(), "a");
        let (b_path, b) = saved(dir.path(), "b");
        let (c_path, c) = saved(dir.path(), "c");
        a.link(b_path.clone(), b.key()).unwrap();
        a.link(c_path.clone(), c.key()).unwrap();
        // Linking again replaces.
        a.link(b_path.clone(), b.key()).unwrap();
        assert_eq!(a.links().len(), 2);
        a.to_file().unwrap().save(&a_path).unwrap();

        let mut loaded = Vault::unlock_with_password(&VaultFile::load(&a_path).unwrap(), "m").unwrap();
        let paths: Vec<_> = loaded.links().iter().map(|l| l.path.clone()).collect();
        assert_eq!(paths, [c_path.clone(), b_path.clone()]);
        let opened = loaded.open_links();
        assert_eq!(names(opened[0].1.as_ref().unwrap()), ["c"]);
        assert_eq!(names(opened[1].1.as_ref().unwrap()), ["b"]);

        // Never in the remote object, and not a content change to sync.
        let remote = loaded.shared_payload();
        let json = serde_json::to_value(&remote).unwrap();
        assert!(json.get("local_links").is_none(), "links uploaded");
        assert!(loaded.same_content(&remote));
        // A pulled copy keeps them; a copy that claims links adds none.
        let mut claimed = json.clone();
        claimed["local_links"] = serde_json::to_value(loaded.links()).unwrap();
        loaded.merge(&serde_json::from_value(claimed.clone()).unwrap()).unwrap();
        assert_eq!(loaded.links().len(), 2);
        let mut other = Vault::create("m", fast_kdf()).unwrap();
        other.payload.vault_id = loaded.vault_id();
        other.merge(&serde_json::from_value(claimed).unwrap()).unwrap();
        assert!(other.links().is_empty());

        assert!(loaded.unlink(&c_path));
        assert!(!loaded.unlink(&c_path));
        assert_eq!(loaded.links().len(), 1);
    }

    #[test]
    fn a_stale_link_fails_alone_and_links_are_followed_one_level() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut a) = saved(dir.path(), "a");
        let (b_path, mut b) = saved(dir.path(), "b");
        let (c_path, c) = saved(dir.path(), "c");
        let (d_path, d) = saved(dir.path(), "d");
        // B links C: opening A's links must not open C.
        b.link(c_path.clone(), c.key()).unwrap();
        b.to_file().unwrap().save(&b_path).unwrap();
        a.link(b_path.clone(), b.key()).unwrap();
        // D's key rotated after it was linked: stale.
        a.link(d_path.clone(), d.key()).unwrap();
        let mut rotated = copy(&d);
        rotated.rotate_key("m", fast_kdf()).unwrap();
        rotated.to_file().unwrap().save(&d_path).unwrap();
        // A file that is gone.
        a.link(dir.path().join("gone.json"), c.key()).unwrap();

        let opened = a.open_links();
        assert_eq!(opened.len(), 3);
        let b_opened = opened[0].1.as_ref().unwrap();
        assert_eq!(names(b_opened), ["b"]);
        assert_eq!(b_opened.links().len(), 1, "B's own link is kept, not followed");
        assert!(matches!(opened[1].1, Err(Error::Unlock)));
        assert!(matches!(opened[2].1, Err(Error::Io(_))));
        // The vault holding them stays usable.
        assert_eq!(names(&a), ["a"]);
        a.add(named("more"));
        assert_eq!(a.entries().len(), 2);
    }

    /// A link to something that is not a regular file is stale and never
    /// read: a FIFO would block the unlock forever.
    #[test]
    fn a_link_to_a_directory_or_fifo_is_stale_and_never_read() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut a) = saved(dir.path(), "a");
        let (b_path, b) = saved(dir.path(), "b");
        a.link(dir.path().to_owned(), b.key()).unwrap();
        #[cfg(unix)]
        {
            let fifo = dir.path().join("fifo.json");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            a.link(fifo, b.key()).unwrap();
        }
        a.link(b_path, b.key()).unwrap();
        let opened = a.open_links();
        let (bad, good) = opened.split_at(opened.len() - 1);
        assert!(bad.iter().all(|(_, r)| matches!(r, Err(Error::InvalidFile(_)))));
        assert_eq!(names(good[0].1.as_ref().unwrap()), ["b"]);
    }

    /// Records this build can't read neither fail the vault nor hide the
    /// good links, and are kept as written on save.
    #[test]
    fn kept_apart_round_trips_stays_home_and_linking_clears_it() {
        let dir = tempfile::tempdir().unwrap();
        let (a_path, mut a) = saved(dir.path(), "a");
        let (b_path, b) = saved(dir.path(), "b");
        let (c_path, _) = saved(dir.path(), "c");
        a.link(b_path.clone(), b.key()).unwrap();
        a.keep_apart(&b_path).unwrap();
        a.keep_apart(&c_path).unwrap();
        a.keep_apart(&c_path).unwrap();
        assert!(a.links().is_empty(), "keeping apart unlinks");
        a.to_file().unwrap().save(&a_path).unwrap();

        let mut loaded = Vault::unlock_with_password(&VaultFile::load(&a_path).unwrap(), "m").unwrap();
        assert_eq!(loaded.kept_apart(), [b_path.clone(), c_path.clone()]);
        let remote = serde_json::to_value(loaded.shared_payload()).unwrap();
        assert!(remote.get("local_kept_apart").is_none(), "kept-apart marks uploaded");
        assert!(loaded.same_content(&loaded.shared_payload()));

        loaded.link(b_path.clone(), b.key()).unwrap();
        assert_eq!(loaded.kept_apart(), [c_path]);
        assert_eq!(loaded.links().len(), 1);
    }

    #[test]
    fn malformed_link_records_are_skipped_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (a_path, mut a) = saved(dir.path(), "a");
        let (b_path, b) = saved(dir.path(), "b");
        a.link(b_path.clone(), b.key()).unwrap();
        let bad = [
            serde_json::json!({"path": "/no/key.json"}),
            serde_json::json!({"path": 5, "key": crypto::encryption::encode_key(b.key())}),
            serde_json::json!({"path": "/short/key.json", "key": "AAAA"}),
            serde_json::json!("junk"),
        ];
        a.payload.links.0.as_array_mut().unwrap().extend(bad.iter().cloned());
        a.to_file().unwrap().save(&a_path).unwrap();

        let reload = || Vault::unlock_with_password(&VaultFile::load(&a_path).unwrap(), "m").unwrap();
        let mut loaded = reload();
        let paths: Vec<_> = loaded.links().iter().map(|l| l.path.clone()).collect();
        assert_eq!(paths, std::slice::from_ref(&b_path));
        assert_eq!(loaded.open_links().len(), 1);
        loaded.add(named("more"));
        loaded.to_file().unwrap().save(&a_path).unwrap();
        let again = reload();
        assert_eq!(again.payload.links.records().len(), 5, "kept on save");
        assert_eq!(again.links().len(), 1);

        // Not even a list: the vault opens without links; linking starts a list.
        let mut odd = Vault::create("m", fast_kdf()).unwrap();
        odd.payload.links = Links(serde_json::json!("oops"));
        odd.to_file().unwrap().save(&a_path).unwrap();
        let mut odd = reload();
        assert!(odd.links().is_empty());
        odd.link(b_path, b.key()).unwrap();
        assert_eq!(odd.links().len(), 1);
    }

    #[test]
    fn merge_keeps_concurrent_edits_and_is_commutative() {
        let (a, b) = diverged();
        let mut ab = copy(&a);
        assert!(ab.merge(&b.payload).unwrap());
        let mut ba = copy(&b);
        assert!(ba.merge(&a.payload).unwrap());
        assert!(ab.same_content(&ba.payload));
        let mut sorted = names(&ab);
        sorted.sort();
        assert_eq!(sorted, ["new on a", "new on b", "one by a", "two by b"]);
        assert_eq!(ab.deleted().unwrap().len(), 1);
    }

    #[test]
    fn merge_is_idempotent() {
        let (mut a, b) = diverged();
        a.merge(&b.payload).unwrap();
        let once = a.payload.clone();
        assert!(!a.merge(&b.payload).unwrap());
        assert!(a.same_content(&once));
    }

    #[test]
    fn merge_rejects_another_vault_and_changes_nothing() {
        let (mut a, _) = diverged();
        let mut other = Vault::create("m", fast_kdf()).unwrap();
        other.add(named("foreign"));
        let before = a.payload.clone();
        assert!(matches!(a.merge(&other.payload), Err(Error::VaultMismatch)));
        assert!(a.same_content(&before));
    }

    #[test]
    fn merge_keeps_local_sync_settings() {
        let mut a = Vault::create("m", fast_kdf()).unwrap();
        let mut b = copy(&a);
        a.set_sync_config(Some(crate::SyncConfig {
            endpoint: "http://a".into(),
            region: "r".into(),
            bucket: "b".into(),
            prefix: String::new(),
            access_key_id: "k".into(),
            secret_access_key: "s".into(),
        }));
        b.merge(&a.payload).unwrap();
        assert!(b.sync_config().is_none());
        a.merge(&b.payload).unwrap();
        assert_eq!(a.sync_config().unwrap().endpoint, "http://a");
    }

    #[test]
    fn a_merge_past_the_size_limit_is_not_saved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut a = Vault::create("m", fast_kdf()).unwrap();
        let mut b = copy(&a);
        let big = |name: &str| {
            let mut input = named(name);
            input.notes = "x".repeat(7 * 1024 * 1024);
            input
        };
        a.add(big("a"));
        b.add(big("b"));
        a.to_file().unwrap().save(&path).unwrap();
        let saved = std::fs::read(&path).unwrap();

        a.merge(&b.payload).unwrap();
        assert!(matches!(a.to_file().unwrap().save(&path), Err(Error::TooLarge)));
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert!(VaultFile::load(&path).is_ok());
    }

    /// What a newer build might have added: one entry field, one shared and
    /// one local-only top-level field.
    fn add_future_fields(v: &mut Vault, id: Uuid) {
        v.write(
            id,
            [(
                "attachment".to_owned(),
                serde_json::json!({"name": "c2VjcmV0", "type": "text/plain"}),
            )]
            .into(),
        )
        .unwrap();
        v.payload
            .unknown
            .0
            .insert("folders".into(), serde_json::json!(["work"]));
        v.payload
            .unknown
            .0
            .insert("local_cache".into(), serde_json::json!("device only"));
    }

    fn attachment(v: &Vault, id: Uuid) -> Option<serde_json::Value> {
        v.get(id).unwrap().unknown.0.get("attachment").cloned()
    }

    #[test]
    fn unknown_fields_survive_load_modify_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.json");
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let future = v.add(named("future")).id;
        let other = v.add(named("other")).id;
        add_future_fields(&mut v, future);
        let expected = attachment(&v, future).unwrap();
        v.to_file().unwrap().save(&path).unwrap();

        let mut loaded = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "m").unwrap();
        loaded.update(other, named("other edited")).unwrap();
        loaded.set_match_mode(other, MatchMode::Exact).unwrap();
        loaded.to_file().unwrap().save(&path).unwrap();
        let mut loaded = Vault::unlock_with_password(&VaultFile::load(&path).unwrap(), "m").unwrap();
        assert_eq!(attachment(&loaded, future), Some(expected.clone()));
        assert_eq!(loaded.payload.unknown.0.len(), 2);

        // Editing the entry itself keeps them too.
        loaded.update(future, named("future edited")).unwrap();
        assert_eq!(attachment(&loaded, future), Some(expected));
        assert_eq!(loaded.get(future).unwrap().name, "future edited");
    }

    #[test]
    fn unknown_fields_survive_merges_both_ways_and_local_ones_stay_home() {
        let mut newer = Vault::create("m", fast_kdf()).unwrap();
        let id = newer.add(named("future")).id;
        let mut older = copy(&newer);
        add_future_fields(&mut newer, id);
        newer.update(id, named("future v2")).unwrap();
        older.add(named("from older"));

        // Older device pulls the newer copy, as sync does with the remote file.
        let remote = newer.payload.shared(newer.epoch());
        assert!(
            !remote.unknown.0.contains_key("local_cache"),
            "local-only field uploaded"
        );
        assert!(older.merge(&remote).unwrap());
        assert!(attachment(&older, id).is_some());
        assert!(older.payload.unknown.0.contains_key("folders"));
        assert!(!older.payload.unknown.0.contains_key("local_cache"));

        // ...edits something else, pushes, and the newer device merges that back.
        let pushed = older.payload.shared(older.epoch());
        assert!(newer.merge(&pushed).unwrap());
        assert!(attachment(&newer, id).is_some());
        assert_eq!(
            newer.payload.unknown.0.get("local_cache"),
            Some(&serde_json::json!("device only"))
        );
        assert!(newer.same_content(&pushed));
        assert_eq!(names(&newer).len(), 2);

        // The newer build changes the field; the older device's stale copy
        // does not win it back.
        newer
            .payload
            .unknown
            .0
            .insert("folders".into(), serde_json::json!(["work", "home"]));
        let changed = newer.payload.shared(newer.epoch());
        assert!(older.merge(&changed).unwrap());
        assert_eq!(older.payload.unknown.0["folders"], serde_json::json!(["work", "home"]));
        let back = older.payload.shared(older.epoch());
        assert!(!newer.merge(&back).unwrap());
        assert_eq!(newer.payload.unknown.0["folders"], serde_json::json!(["work", "home"]));
    }

    #[test]
    fn find_prefers_id_then_exact_name_then_substring() {
        let mut vault = Vault::create("pw", fast_kdf()).unwrap();
        let named = |n: &str| {
            let mut input = sample();
            input.name = n.into();
            input
        };
        let github = vault.add(named("GitHub")).id;
        vault.add(named("GitHub Work"));
        vault.add(named("Hetzner"));
        let names = |q: &str| vault.find(q).iter().map(|e| e.name.clone()).collect::<Vec<_>>();
        assert_eq!(names("github"), ["GitHub"]);
        assert_eq!(names("git"), ["GitHub", "GitHub Work"]);
        assert_eq!(names(&github.to_string()), ["GitHub"]);
        assert!(names("nope").is_empty());
    }

    /// Format 4 files have their own payload label: a format 4 file labelled
    /// as version 3 does not unlock (instead of loading as something else).
    #[test]
    fn a_mislabelled_format_4_file_does_not_unlock() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        v.add(named("x"));
        let mut file = v.to_file().unwrap();
        assert_eq!(file.version, VERSION);
        file.version = 3;
        assert!(matches!(Vault::unlock_with_password(&file, "m"), Err(Error::Unlock)));
    }

    /// M4: a confirmed upload only removes ids from the local pending list,
    /// so marking it can never grow the local file.
    #[test]
    fn marking_an_upload_synced_only_shrinks_the_local_state() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        for i in 0..50 {
            v.add(named(&format!("e{i}")));
        }
        let before = serde_json::to_vec(&v.payload).unwrap().len();
        assert_eq!(v.payload.pending.len(), 50);
        let uploaded = v.shared_payload();
        v.mark_synced(&uploaded);
        assert!(v.payload.pending.is_empty());
        assert!(serde_json::to_vec(&v.payload).unwrap().len() < before);
    }

    fn passkey(rp_id: &str, user: &str) -> crate::passkey::Passkey {
        crate::passkey::Passkey::create(
            crate::passkey::Algorithm::Es256,
            rp_id,
            b"handle",
            user,
            user,
            1_779_235_200,
        )
    }

    /// The `private_key` member of a stored passkey.
    fn private_key(p: &crate::passkey::Passkey) -> String {
        let v: serde_json::Value = serde_json::from_str(&p.to_text()).unwrap();
        v["private_key"].as_str().unwrap().to_owned()
    }

    #[test]
    fn passkeys_are_saved_found_suggested_and_removed() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let site = v.add(sample()).id;
        assert_eq!(v.suggest_entry_for_passkey("example.com", "me"), Some(site));
        assert_eq!(v.suggest_entry_for_passkey("login.example.com", "me"), Some(site));
        assert_eq!(v.suggest_entry_for_passkey("example.com", "you"), None);

        let p = passkey("example.com", "me");
        assert_eq!(v.save_passkey(&p, Some(site)).unwrap(), site);
        assert_eq!(v.get(site).unwrap().password, "hunter2");
        assert_eq!(
            v.passkeys_for("example.com", &[]),
            [(site, "Example".to_string(), "me".to_string(), p.credential_id.clone())]
        );
        assert!(v.passkeys_for("example.com", &[vec![1]]).is_empty());
        assert!(v.passkeys_for("login.example.com", &[]).is_empty(), "exactly its rp id");
        assert!(v.has_excluded("example.com", std::slice::from_ref(&p.credential_id)));
        assert!(!v.has_excluded("example.com", &[]));
        assert!(!v.has_excluded("other.com", std::slice::from_ref(&p.credential_id)));
        assert_eq!(v.suggest_entry_for_passkey("example.com", "me"), None, "it has one now");

        let new = v.save_passkey(&passkey("github.com", "octo"), None).unwrap();
        let e = v.get(new).unwrap();
        assert_eq!(
            (
                e.name.as_str(),
                e.url.as_deref(),
                e.username.as_str(),
                e.password.as_str()
            ),
            ("github.com", Some("https://github.com"), "octo", "")
        );
        assert!(v.history(new).unwrap()[0].created);

        v.add(sample());
        v.add(sample());
        assert_eq!(v.suggest_entry_for_passkey("example.com", "me"), None, "two candidates");

        v.remove_passkey(site).unwrap();
        assert_eq!(v.get(site).unwrap().passkey, None);
        assert!(v.passkeys_for("example.com", &[]).is_empty());
        assert_eq!(v.history(site).unwrap()[0].fields, ["passkey"]);
    }

    #[test]
    fn editing_an_entry_never_changes_its_passkey() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let id = v.add(sample()).id;
        v.save_passkey(&passkey("example.com", "me"), Some(id)).unwrap();
        let stored = v.get(id).unwrap().passkey.clone();
        let mut edit = named("Renamed");
        edit.password = String::new();
        v.update(id, edit).unwrap();
        v.set_otp(id, Some("JBSWY3DPEHPK3PXP".into())).unwrap();
        v.set_match_mode(id, MatchMode::Exact).unwrap();
        let v = copy(&v);
        assert_eq!(v.get(id).unwrap().passkey, stored);
        assert_eq!(v.get(id).unwrap().name, "Renamed");
        assert!(
            v.history(id).unwrap()[..3]
                .iter()
                .all(|h| !h.fields.iter().any(|f| f == "passkey"))
        );
    }

    #[test]
    fn an_unknown_passkey_version_is_kept_and_never_used() {
        let p = passkey("example.com", "me");
        let newer = p.to_text().replacen(r#""v":1"#, r#""v":3"#, 1);
        for text in [newer, "not a passkey".to_string()] {
            let mut v = Vault::create("m", fast_kdf()).unwrap();
            let id = v.add(sample()).id;
            v.write(
                id,
                [("passkey".to_owned(), serde_json::Value::String(text.clone()))].into(),
            )
            .unwrap();
            let mut v = copy(&v);
            v.update(id, named("edited")).unwrap();
            let v = copy(&v);
            let e = v.get(id).unwrap();
            assert_eq!(e.passkey.as_deref(), Some(text.as_str()), "written back unchanged");
            assert!(e.usable_passkey().is_none());
            assert!(v.passkeys_for("example.com", &[]).is_empty());
            assert!(!v.has_excluded("example.com", std::slice::from_ref(&p.credential_id)));
            assert_eq!(v.suggest_entry_for_passkey("example.com", "me"), None);
            let set = v
                .history(id)
                .unwrap()
                .into_iter()
                .find(|h| h.fields == ["passkey"])
                .unwrap();
            assert_eq!(set.values.0["passkey"], "Passkey from a newer version");
        }
    }

    #[test]
    fn concurrent_passkeys_on_one_entry_keep_one_whole_and_the_other_in_history() {
        let mut a = Vault::create("m", fast_kdf()).unwrap();
        let id = a.add(sample()).id;
        let mut b = copy(&a);
        b.as_other_device();
        let (pa, pb) = (passkey("example.com", "me"), passkey("example.com", "me"));
        a.save_passkey(&pa, Some(id)).unwrap();
        b.save_passkey(&pb, Some(id)).unwrap();
        a.merge(&b.shared_payload()).unwrap();
        b.merge(&a.shared_payload()).unwrap();
        let won = a.get(id).unwrap().passkey.clone().unwrap();
        assert_eq!(b.get(id).unwrap().passkey.as_ref(), Some(&won));
        let lost = if won == pa.to_text() {
            &pb
        } else {
            assert_eq!(won, pb.to_text());
            &pa
        };
        assert!(a.get(id).unwrap().usable_passkey().is_some());
        let h = a.history(id).unwrap();
        let other = h.iter().find(|i| i.concurrent).expect("the other one, flagged");
        a.restore(id, other.op).unwrap();
        assert_eq!(a.get(id).unwrap().passkey, Some(lost.to_text()));
    }

    #[test]
    fn a_passkey_is_never_revealed_by_history() {
        let mut v = Vault::create("m", fast_kdf()).unwrap();
        let id = v.add(sample()).id;
        let (first, second) = (passkey("example.com", "me"), passkey("example.com", "me"));
        v.save_passkey(&first, Some(id)).unwrap();
        v.save_passkey(&second, Some(id)).unwrap();
        let h = v.history(id).unwrap();
        assert!(log::is_public_field("passkey"));
        for item in &h {
            for (field, value) in &item.values.0 {
                let shown = v.version_value(id, item.op, field).unwrap().unwrap();
                for p in [&first, &second] {
                    assert!(!value.to_string().contains(&private_key(p)));
                    assert!(!shown.to_string().contains(&private_key(p)));
                }
            }
        }
        assert_eq!(
            h[0].values.0["passkey"],
            "Passkey for example.com, me, created 2026-05-20"
        );
        // Restore works like any field.
        let older = h.iter().filter(|i| i.fields == ["passkey"]).nth(1).unwrap();
        v.restore(id, older.op).unwrap();
        assert_eq!(v.get(id).unwrap().passkey, Some(first.to_text()));
    }

    /// Timing (release build): `cargo test -p riegel-core --release -- --ignored timing --nocapture`.
    #[test]
    #[ignore]
    fn timing_of_load_and_one_edit() {
        for n in [5_000usize, 20_000] {
            let mut v = Vault::create("m", fast_kdf()).unwrap();
            let entries = n / 5;
            let ids: Vec<Uuid> = (0..entries).map(|i| v.add(named(&format!("entry {i}"))).id).collect();
            // Four edits per entry, written as one batch of ops (fast).
            let mut ops = v.parsed().unwrap();
            for round in 0..4u64 {
                for id in &ids {
                    let op = log::new_op(
                        v.vault_id(),
                        &[],
                        v.log_device(),
                        1 + round,
                        *id,
                        [("password".to_owned(), serde_json::Value::String(format!("p{round}")))].into(),
                    )
                    .unwrap();
                    let mut b = op.body.clone();
                    b.fields.get_mut("password").unwrap().rev = 2 + round;
                    ops.push(Op::write(v.vault_id(), b).unwrap());
                }
            }
            let pending = v.pending();
            v.set_log(ops, pending);
            let file = v.to_file().unwrap();
            let t = std::time::Instant::now();
            let mut loaded = Vault::unlock_with_key(&file, v.key().clone()).unwrap();
            let load = t.elapsed();
            let t = std::time::Instant::now();
            let mut input = named("entry 0");
            input.password = "changed".into();
            loaded.update(ids[0], input).unwrap();
            let edit = t.elapsed();
            let t = std::time::Instant::now();
            let _ = loaded.to_file().unwrap();
            let save = t.elapsed();
            println!(
                "{n} ops ({} held): load {load:?}, one edit {edit:?}, encrypt for save {save:?}",
                loaded.payload.ops.len()
            );
        }
    }
}
