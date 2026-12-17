//! The synced copy, format version 3: the payload encrypted under the
//! current sync key, that key wrapped for every device (HPKE), and proofs
//! that link every older key to it. What a device accepts from the bucket
//! is decided here, without IO. See `docs/sync-protocol.md`.

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{EpochKey, KEY_LENGTH, Payload, Vault, VaultKey, decrypt_checked};
use crate::Device;
use crate::kem::{self, Alg, KemSecret};
use crate::{Error, Result};

pub const REMOTE_VERSION: u32 = 4;
const V2_REMOTE_AAD: &[u8] = b"riegel:v2:remote";
const V3_REMOTE_AAD: &[u8] = b"riegel:v3:remote";
const REMOTE_AAD: &[u8] = b"riegel:v4:remote";
/// The payload is padded with spaces to a multiple of this before encryption.
const PAD: usize = 4096;
const WRAP_INFO: &[u8] = b"riegel wrap v3";
const PROOF_LABEL: &[u8] = b"riegel epoch v3";
/// HKDF labels: the sync key itself is only ever used through these.
const DATA_KEY: &[u8] = b"riegel:v3:data-key";
const PROOF_KEY: &[u8] = b"riegel:v3:proof-key";

/// The object in the bucket. `epoch`, `wraps` and `proofs` are hints: every
/// one of them is checked before anything is relied on. Version 2 objects
/// parse too (without them).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteFile {
    pub version: u32,
    pub vault_id: Uuid,
    #[serde(default)]
    pub epoch: u64,
    /// Device id → base64(HPKE enc ‖ sealed sync key of `epoch`).
    #[serde(default)]
    pub wraps: BTreeMap<Uuid, String>,
    /// Older epoch m → base64(HMAC under key m, linking it to key `epoch`).
    #[serde(default)]
    pub proofs: BTreeMap<u64, String>,
    pub data: String,
}

/// Why a synced copy was not accepted. Nothing was changed when one of
/// these is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    #[error("the synced copy is older than this device's (epoch {remote} < {local}): it was rolled back")]
    Rollback { remote: u64, local: u64 },
    #[error("the synced copy is malformed")]
    Malformed,
    #[error("the synced copy does not open with this vault's current sync key: it is damaged, or another vault")]
    Undecryptable,
    #[error("cannot open the remote copy: this device may have been removed, or the copy is damaged")]
    NoWrap,
    #[error("the synced copy failed verification: it is damaged or forged")]
    Unverified,
    #[error("this device was removed from the synced vault")]
    Removed,
    #[error("this vault now uses per-device keys: pair this device again")]
    NeedsPairing,
}

/// What a newly joining device trusts the synced copy through.
#[derive(Clone, Copy)]
pub enum Anchor {
    /// From the pairing response: the epoch and SHA-256 of its sync key. A
    /// later epoch is accepted only through its proof from this one.
    KeyHash { epoch: u64, hash: [u8; 32] },
    /// A recovery kit: whatever its own wrap opens (see the protocol
    /// document for why that is all a kit can do).
    OwnWrap,
}

/// A verified synced copy, ready for [`Vault::accept`].
pub struct Opened {
    pub(super) payload: Payload,
    pub(super) epoch: u64,
    /// The object's format version (3 or 4).
    pub(super) version: u32,
    pub(super) key: VaultKey,
    wraps: BTreeSet<Uuid>,
}

impl Opened {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn payload(&self) -> &Payload {
        &self.payload
    }

    pub fn key_hash(&self) -> [u8; 32] {
        kem::sha256(&*self.key)
    }
}

impl RemoteFile {
    /// Parses a downloaded object; anything that is not one is [`Rejected::Malformed`].
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let file: Self = serde_json::from_slice(bytes).map_err(|_| Rejected::Malformed)?;
        Ok(file)
    }

    /// For a device that is not a member yet (pairing, recovery kit):
    /// verifies the copy as `device_id` holding `secret` (an `alg` key),
    /// through `anchor`.
    pub fn open_as(
        &self,
        vault_id: Uuid,
        device_id: Uuid,
        alg: Alg,
        secret: &KemSecret,
        anchor: Anchor,
    ) -> Result<Opened> {
        check_version(self)?;
        let check = match anchor {
            Anchor::KeyHash { epoch, hash } => Check::Hash { epoch, hash },
            Anchor::OwnWrap => Check::OwnWrap,
        };
        Ok(verify(self, vault_id, device_id, alg, &**secret, check)?)
    }
}

/// Version 4, and 3 before the upgrade (Migration); 2 is older (a rollback
/// for members, see [`Vault::open_remote`]), anything newer is reported as such.
fn check_version(file: &RemoteFile) -> Result<()> {
    match file.version {
        3 | REMOTE_VERSION => Ok(()),
        2 => Err(Rejected::Rollback { remote: 0, local: 1 }.into()),
        v if v > REMOTE_VERSION => Err(Error::Version(v)),
        _ => Err(Rejected::Malformed.into()),
    }
}

enum Check<'a> {
    Held {
        epoch: u64,
        keys: &'a [EpochKey],
        devices: &'a [Device],
    },
    Hash {
        epoch: u64,
        hash: [u8; 32],
    },
    OwnWrap,
}

fn data_aad(version: u32, vault_id: Uuid, epoch: u64) -> Vec<u8> {
    let label = if version == 3 { V3_REMOTE_AAD } else { REMOTE_AAD };
    [label, vault_id.as_bytes(), &epoch.to_be_bytes()].concat()
}

fn wrap_info(vault_id: Uuid, epoch: u64, device_id: Uuid) -> Vec<u8> {
    [
        WRAP_INFO,
        vault_id.as_bytes(),
        &epoch.to_be_bytes(),
        device_id.as_bytes(),
    ]
    .concat()
}

fn proof_message(vault_id: Uuid, m: u64, n: u64, key_n: &[u8; KEY_LENGTH]) -> Vec<u8> {
    [
        PROOF_LABEL,
        vault_id.as_bytes(),
        &m.to_be_bytes(),
        &n.to_be_bytes(),
        &kem::sha256(key_n),
    ]
    .concat()
}

fn make_proof(key_m: &[u8; KEY_LENGTH], vault_id: Uuid, m: u64, n: u64, key_n: &[u8; KEY_LENGTH]) -> String {
    let proof_key = kem::derive(key_m, PROOF_KEY);
    B64.encode(kem::hmac(&*proof_key, &proof_message(vault_id, m, n, key_n)))
}

fn check_proof(
    proofs: &BTreeMap<u64, String>,
    key_m: &[u8; KEY_LENGTH],
    vault_id: Uuid,
    m: u64,
    n: u64,
    key_n: &[u8; KEY_LENGTH],
) -> bool {
    let Some(tag) = proofs.get(&m).and_then(|p| B64.decode(p).ok()) else {
        return false;
    };
    let proof_key = kem::derive(key_m, PROOF_KEY);
    kem::hmac_verify(&*proof_key, &proof_message(vault_id, m, n, key_n), &tag)
}

fn open_wrap(file: &RemoteFile, device_id: Uuid, alg: Alg, secret: &[u8]) -> std::result::Result<VaultKey, Rejected> {
    let sealed = file
        .wraps
        .get(&device_id)
        .and_then(|w| B64.decode(w).ok())
        .ok_or(Rejected::NoWrap)?;
    let plain = kem::open(
        alg,
        secret,
        &wrap_info(file.vault_id, file.epoch, device_id),
        &[],
        &sealed,
    )
    .map_err(|_| Rejected::NoWrap)?;
    let key: [u8; KEY_LENGTH] = plain.as_slice().try_into().map_err(|_| Rejected::NoWrap)?;
    Ok(Zeroizing::new(key))
}

/// The acceptance algorithm (protocol document, "Accepting a remote
/// object"). Pure: decides, changes nothing.
fn verify(
    file: &RemoteFile,
    vault_id: Uuid,
    device_id: Uuid,
    alg: Alg,
    secret: &[u8],
    check: Check<'_>,
) -> std::result::Result<Opened, Rejected> {
    if file.vault_id != vault_id {
        return Err(Rejected::Undecryptable);
    }
    let n = file.epoch;
    if n == 0 {
        return Err(Rejected::Malformed);
    }
    let held_key = |keys: &[EpochKey], epoch: u64| {
        keys.iter()
            .find(|k| k.epoch == epoch)
            .and_then(|k| k.key.decode())
            .ok_or(Rejected::Unverified)
    };
    // The candidate key of epoch n, and whether it was already held.
    let (key, held) = match &check {
        Check::Held { epoch: v, keys, .. } => {
            if n < *v {
                return Err(Rejected::Rollback { remote: n, local: *v });
            }
            let key_v = held_key(keys, *v)?;
            if n == *v {
                (key_v, true)
            } else {
                let candidate = open_wrap(file, device_id, alg, secret)?;
                if !check_proof(&file.proofs, &key_v, vault_id, *v, n, &candidate) {
                    return Err(Rejected::Unverified);
                }
                (candidate, false)
            }
        }
        Check::Hash { epoch: a, .. } if n < *a => return Err(Rejected::Rollback { remote: n, local: *a }),
        Check::Hash { .. } | Check::OwnWrap => (open_wrap(file, device_id, alg, secret)?, false),
    };

    let data_key = kem::derive(&*key, DATA_KEY);
    let json =
        decrypt_checked(&file.data, &data_key, &data_aad(file.version, vault_id, n)).map_err(|structural| {
            match (structural, held) {
                (true, _) => Rejected::Malformed,
                (false, true) => Rejected::Undecryptable,
                (false, false) => Rejected::Unverified,
            }
        })?;
    let payload: Payload = serde_json::from_str(&json).map_err(|_| Rejected::Malformed)?;
    if payload.vault_id != vault_id {
        return Err(Rejected::Unverified);
    }
    // F1: every op well-formed, and (format 3) every entry a format 3
    // entry, else the whole copy is refused: sync and repair agree.
    // The same conversion merge uses, so verification and merge agree.
    if super::remote_ops(vault_id, &payload).is_err() {
        return Err(Rejected::Malformed);
    }
    // One record per device id: with two, the checks below would see one
    // and the wraps another.
    let mut ids = BTreeSet::new();
    if !payload.devices.iter().all(|d| ids.insert(d.id)) {
        return Err(Rejected::Unverified);
    }

    // The history: key n as opened, nothing newer, no epoch twice, and
    // every key this device already holds unchanged.
    let history = &payload.sync_keys;
    let mut seen = BTreeSet::new();
    if history.iter().any(|k| k.epoch > n || !seen.insert(k.epoch)) {
        return Err(Rejected::Unverified);
    }
    let in_history = |epoch: u64| history.iter().find(|k| k.epoch == epoch).and_then(|k| k.key.decode());
    if in_history(n).as_deref() != Some(&*key) {
        return Err(Rejected::Unverified);
    }
    match &check {
        Check::Held { keys, devices, .. } => {
            for k in keys.iter() {
                if in_history(k.epoch).as_deref() != k.key.decode().as_deref() {
                    return Err(Rejected::Unverified);
                }
            }
            // A device entry this device knows never changes, except that a
            // removal is added: no swapped key, no undone removal.
            for known in devices.iter() {
                if let Some(theirs) = payload.devices.iter().find(|d| d.id == known.id)
                    && (!known.same_identity(theirs) || (known.is_removed() && !theirs.is_removed()))
                {
                    return Err(Rejected::Unverified);
                }
            }
        }
        Check::Hash { epoch: a, hash } => {
            let key_a = in_history(*a).ok_or(Rejected::Unverified)?;
            if kem::sha256(&*key_a) != *hash {
                return Err(Rejected::Unverified);
            }
            if *a != n && !check_proof(&file.proofs, &key_a, vault_id, *a, n, &key) {
                return Err(Rejected::Unverified);
            }
        }
        Check::OwnWrap => {}
    }

    match payload.devices.iter().find(|d| d.id == device_id) {
        Some(d) if d.is_removed() => return Err(Rejected::Removed),
        Some(_) => {}
        None => return Err(Rejected::Unverified),
    }
    Ok(Opened {
        payload,
        epoch: n,
        version: file.version,
        key,
        wraps: file.wraps.keys().copied().collect(),
    })
}

impl Vault {
    /// Verifies a downloaded copy against this device's verified epoch and
    /// keys: an older epoch is a rollback; the same epoch must open with the
    /// current key; a newer one only through this device's wrap, the proof
    /// from its current key, a history agreeing with every key it holds and
    /// a device list that still has it. Changes nothing.
    pub fn open_remote(&self, file: &RemoteFile) -> Result<Opened> {
        let m = self.payload.member.as_ref().ok_or(Error::NotSynced)?;
        if file.version == 2 {
            // A version 2 copy after the upgrade: put back by someone
            // holding the old shared key, or an old backup.
            return Err(Rejected::Rollback {
                remote: 0,
                local: m.epoch,
            }
            .into());
        }
        check_version(file)?;
        let (alg, secret) = self.identity()?;
        let check = Check::Held {
            epoch: m.epoch,
            keys: &self.payload.sync_keys,
            devices: &self.payload.devices,
        };
        let opened = verify(file, self.payload.vault_id, m.device_id, alg, &*secret, check)?;
        if opened.version < REMOTE_VERSION && self.payload.format_seen >= REMOTE_VERSION {
            // A genuine format 3 copy after the upgrade: an old object put back.
            return Err(Rejected::Rollback {
                remote: file.epoch,
                local: m.epoch,
            }
            .into());
        }
        Ok(opened)
    }

    /// Takes in a verified copy: adopts its sync key if newer (the only
    /// place the verified epoch advances) and then its device list as it is,
    /// then merges. Returns whether anything changed.
    pub fn accept(&mut self, opened: &Opened) -> Result<bool> {
        if opened.payload.vault_id != self.payload.vault_id {
            return Err(Error::VaultMismatch);
        }
        let format_seen = self.payload.format_seen.max(opened.version);
        let seen_changed = std::mem::replace(&mut self.payload.format_seen, format_seen) != format_seen;
        let m = self.payload.member.as_mut().ok_or(Error::NotSynced)?;
        // The copy exists: from now on a missing one is never re-created.
        let mut changed = !std::mem::replace(&mut m.confirmed, true) || seen_changed;
        if opened.epoch > m.epoch {
            let previous = m.epoch;
            m.epoch = opened.epoch;
            // A new epoch brings its device list whole, not merged: every
            // legitimate membership change is in it (rotations are made by
            // devices that accepted the latest copy, and additions and
            // removals are saved locally only after their upload). Anything
            // only here came from a copy of the old epoch, which a removed
            // device could have forged.
            self.payload.devices = opened.payload.devices.clone();
            if !self.payload.sync_keys.iter().any(|k| k.epoch == opened.epoch) {
                self.payload.sync_keys.push(EpochKey {
                    epoch: opened.epoch,
                    key: super::EncodedKey::new(&opened.key),
                });
            }
            // A4: a repair of the epoch this device held merges by union;
            // otherwise A1/A2.
            if opened.payload.repaired_from != Some(previous) {
                self.advance(&opened.payload)?;
                return Ok(true);
            }
            changed = true;
        }
        Ok(self.merge(&opened.payload)? || changed)
    }

    /// Whether `opened` already is what [`Vault::to_remote`] would upload:
    /// same epoch, same content, a wrap for exactly the current devices.
    pub fn up_to_date(&self, opened: &Opened) -> bool {
        let active: BTreeSet<Uuid> = self
            .payload
            .devices
            .iter()
            .filter(|d| !d.is_removed())
            .map(|d| d.id)
            .collect();
        opened.version == REMOTE_VERSION
            && opened.epoch == self.epoch()
            && opened.wraps == active
            && self.same_content(&opened.payload)
    }

    /// The copy to upload, at this device's verified epoch: the shared
    /// payload under that epoch's key, the key wrapped for every device not
    /// removed, and a proof from every older key.
    pub fn to_remote(&self) -> Result<RemoteFile> {
        let m = self.payload.member.as_ref().ok_or(Error::NotSynced)?;
        let n = m.epoch;
        let vault_id = self.payload.vault_id;
        let key = self.sync_key(n).ok_or(Error::NotSynced)?;
        let mut wraps = BTreeMap::new();
        for d in self.payload.devices.iter().filter(|d| !d.is_removed()) {
            let alg = Alg::from_name(&d.alg).ok_or_else(|| Error::UnsupportedDevice(d.name.clone()))?;
            let public = B64
                .decode(&d.kem_pub)
                .map_err(|_| Error::UnsupportedDevice(d.name.clone()))?;
            let sealed = kem::seal(alg, &public, &wrap_info(vault_id, n, d.id), &[], &*key)
                .map_err(|_| Error::UnsupportedDevice(d.name.clone()))?;
            wraps.insert(d.id, B64.encode(sealed));
        }
        let mut proofs = BTreeMap::new();
        for k in self.payload.sync_keys.iter().filter(|k| k.epoch < n) {
            let key_m = k.key.decode().ok_or(Error::NotSynced)?;
            proofs.insert(k.epoch, make_proof(&key_m, vault_id, k.epoch, n, &key));
        }
        let mut json = Zeroizing::new(serde_json::to_string(&self.payload.shared(n))?);
        // Padding: sizes in steps of 4 KiB (trailing whitespace is valid JSON).
        let pad = json.len().div_ceil(PAD) * PAD - json.len();
        json.extend(std::iter::repeat_n(' ', pad));
        let data_key = kem::derive(&*key, DATA_KEY);
        Ok(RemoteFile {
            version: REMOTE_VERSION,
            vault_id,
            epoch: n,
            wraps,
            proofs,
            data: crypto::encryption::encrypt_secret_with_aad(
                &json,
                &data_key,
                &data_aad(REMOTE_VERSION, vault_id, n),
            )?,
        })
    }

    /// Tests (also of other crates): this vault's sync state as a format 3
    /// object whose content is `entries`, as a build before the change log
    /// would have written it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn to_remote_format3<E: Serialize>(&self, entries: &[E]) -> Result<RemoteFile> {
        let mut file = self.to_remote()?;
        let n = self.epoch();
        let mut json = serde_json::to_value(self.payload.shared(n))?;
        let obj = json.as_object_mut().ok_or(Error::Malformed)?;
        obj.remove("ops");
        obj.insert("entries".into(), serde_json::to_value(entries)?);
        obj.insert("tombstones".into(), serde_json::json!([]));
        let key = self.sync_key(n).ok_or(Error::NotSynced)?;
        let data_key = kem::derive(&*key, DATA_KEY);
        file.version = 3;
        file.data = crypto::encryption::encrypt_secret_with_aad(
            &json.to_string(),
            &data_key,
            &data_aad(3, self.vault_id(), n),
        )?;
        Ok(file)
    }

    /// A version 2 copy, opened with the version 2 shared key(s) this
    /// device kept. Only before the upgrade ([`Membership::Legacy`](super::Membership)).
    /// [`Rejected::NeedsPairing`] when none opens it (rotated on a device
    /// that then upgraded, or another vault).
    pub fn open_legacy(&self, file: &RemoteFile) -> Result<Payload> {
        if file.version != 2 {
            return Err(match file.version {
                REMOTE_VERSION => Rejected::NeedsPairing.into(),
                v if v > REMOTE_VERSION => Error::Version(v),
                _ => Rejected::Malformed.into(),
            });
        }
        for encoded in &self.payload.legacy_keys {
            let key = encoded.decode().ok_or(Error::Unlock)?;
            match decrypt_checked(&file.data, &key, V2_REMOTE_AAD) {
                Ok(json) => {
                    let payload: Payload = serde_json::from_str(&json).map_err(|_| Rejected::Malformed)?;
                    if payload.vault_id != self.payload.vault_id || file.vault_id != payload.vault_id {
                        return Err(Rejected::Malformed.into());
                    }
                    return Ok(payload);
                }
                Err(true) => return Err(Rejected::Malformed.into()),
                Err(false) => continue,
            }
        }
        Err(Rejected::NeedsPairing.into())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::KdfParams;
    use super::*;
    use crate::{Device, EntryInput, SyncConfig, UnknownFields};

    pub(crate) fn config() -> SyncConfig {
        SyncConfig {
            endpoint: "http://localhost:9000".into(),
            region: "us-east-1".into(),
            bucket: "riegel".into(),
            prefix: "p/".into(),
            access_key_id: "AKID".into(),
            secret_access_key: "s3cret-value".into(),
        }
    }

    pub(crate) fn device(name: &str, public: &[u8]) -> Device {
        Device {
            id: Uuid::new_v4(),
            name: name.into(),
            alg: kem::ALG_MLKEM768_P256.into(),
            kem_pub: B64.encode(public),
            added_at: 1,
            added_by: None,
            removed_at: None,
            kind: None,
            replaces: None,
            unknown: UnknownFields::default(),
        }
    }

    fn fast() -> KdfParams {
        KdfParams::with_costs(8, 1, 1)
    }

    fn fresh_key() -> VaultKey {
        Zeroizing::new(crypto::encryption::generate_key())
    }

    fn entry(name: &str) -> EntryInput {
        let mut input = EntryInput::default();
        input.name = name.into();
        input
    }

    /// The first device of a synced vault.
    fn founder(name: &str) -> Vault {
        let mut v = Vault::create("pw", fast()).unwrap();
        v.set_sync_config(Some(config()));
        let (secret, public) = kem::generate();
        v.begin_sync(device(name, &public), &secret, &fresh_key());
        v
    }

    /// `approver` adds a new device (pairing, minus the transport) and the
    /// new device's vault is built from the copy it then uploads.
    fn pair(approver: &mut Vault, bucket: &mut Option<RemoteFile>, name: &str) -> Vault {
        sync(approver, bucket).unwrap();
        let (secret, public) = kem::generate();
        let mut d = device(name, &public);
        d.added_by = approver.device_id();
        let id = d.id;
        approver.add_device(d);
        sync(approver, bucket).unwrap();
        let anchor = Anchor::KeyHash {
            epoch: approver.epoch(),
            hash: approver.sync_key_hash().unwrap(),
        };
        let opened = bucket
            .as_ref()
            .unwrap()
            .open_as(approver.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
            .unwrap();
        Vault::from_remote(&opened, config(), id, &secret, "pw", fast()).unwrap()
    }

    /// Through JSON, as the bucket stores it.
    fn stored(file: &RemoteFile) -> RemoteFile {
        RemoteFile::parse(&serde_json::to_vec(file).unwrap()).unwrap()
    }

    /// One sync against an in-memory bucket.
    fn sync(v: &mut Vault, bucket: &mut Option<RemoteFile>) -> Result<()> {
        match bucket {
            Some(file) => {
                let opened = v.open_remote(&stored(file))?;
                v.accept(&opened)?;
                if !v.up_to_date(&opened) {
                    *bucket = Some(v.to_remote()?);
                }
            }
            None => *bucket = Some(v.to_remote()?),
        }
        Ok(())
    }

    fn rotate(v: &mut Vault, bucket: &mut Option<RemoteFile>, remove: &[Uuid]) {
        sync(v, bucket).unwrap();
        v.rotate_sync(v.epoch() + 1, &fresh_key(), remove, 9).unwrap();
        *bucket = Some(v.to_remote().unwrap());
    }

    fn names(v: &Vault) -> Vec<String> {
        let mut n: Vec<_> = v.entries().iter().map(|e| e.name.clone()).collect();
        n.sort();
        n
    }

    /// Everything about `v` a rejected copy must leave alone.
    fn state(v: &Vault) -> (u64, Vec<String>, Vec<Device>, usize) {
        (v.epoch(), names(v), v.devices().to_vec(), v.payload.sync_keys.len())
    }

    fn expect(v: &Vault, file: &RemoteFile, want: Rejected) {
        let before = state(v);
        match v.open_remote(&stored(file)) {
            Err(Error::Remote(got)) => assert_eq!(got, want),
            Err(e) => panic!("expected {want:?}, got {e}"),
            Ok(_) => panic!("expected {want:?}, but it was accepted"),
        }
        assert_eq!(state(v), before);
    }

    /// `approver` adds a device as a build before the post-quantum keys
    /// paired it (a P-256 key); returns its vault and P-256 secret.
    fn p256_member(approver: &mut Vault, bucket: &mut Option<RemoteFile>, name: &str) -> (Vault, KemSecret) {
        sync(approver, bucket).unwrap();
        let (secret, public) = kem::generate_with(Alg::P256);
        let mut old = device(name, &public);
        old.alg = kem::ALG_P256.into();
        old.added_by = approver.device_id();
        let id = old.id;
        approver.add_device(old);
        sync(approver, bucket).unwrap();
        let anchor = Anchor::KeyHash {
            epoch: approver.epoch(),
            hash: approver.sync_key_hash().unwrap(),
        };
        let file = bucket.as_ref().unwrap();
        // Its wrap is P-256: the hybrid reading of the same secret opens nothing.
        assert!(
            file.open_as(approver.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
                .is_err()
        );
        let opened = file
            .open_as(approver.vault_id(), id, Alg::P256, &secret, anchor)
            .unwrap();
        let v = Vault::from_remote(&opened, config(), id, &secret, "pw", fast()).unwrap();
        (v, secret)
    }

    /// One re-key of `v`, uploaded.
    fn rekey(v: &mut Vault, bucket: &mut Option<RemoteFile>) {
        sync(v, bucket).unwrap();
        assert!(v.prepare_rekey());
        v.apply_rekey(&fresh_key(), 9).unwrap();
        *bucket = Some(v.to_remote().unwrap());
    }

    /// A device paired by a build before the post-quantum keys keeps its
    /// P-256 key: it still gets wraps and syncs beside hybrid devices.
    #[test]
    fn a_p256_device_keeps_syncing_beside_hybrid_ones() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let mut b = pair(&mut a, &mut bucket, "Phone");
        let (mut c, _) = p256_member(&mut a, &mut bucket, "Old laptop");
        c.add(entry("from the old laptop"));
        sync(&mut c, &mut bucket).unwrap();
        // Across a rotation too.
        rotate(&mut a, &mut bucket, &[]);
        for v in [&mut b, &mut c, &mut a] {
            sync(v, &mut bucket).unwrap();
        }
        assert_eq!(names(&b), ["from the old laptop"]);
        assert_eq!(b.epoch(), c.epoch());
    }

    /// A re-key: a new hybrid entry replaces the P-256 one in one rotation,
    /// so the old key opens nothing written afterwards.
    #[test]
    fn a_p256_device_is_rekeyed_and_its_old_key_opens_nothing_after() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let (mut c, old_secret) = p256_member(&mut a, &mut bucket, "Old laptop");
        let old_id = c.device_id().unwrap();
        assert!(c.needs_rekey() && !a.needs_rekey());
        rekey(&mut c, &mut bucket);
        let new_id = c.device_id().unwrap();
        assert_ne!(new_id, old_id);
        assert!(!c.needs_rekey());
        let me = c.devices().iter().find(|d| d.id == new_id).unwrap();
        assert_eq!(
            (me.alg.as_str(), me.replaces, me.added_by, me.name.as_str()),
            (kem::ALG_MLKEM768_P256, Some(old_id), Some(old_id), "Old laptop")
        );
        let file = bucket.clone().unwrap();
        assert!(!file.wraps.contains_key(&old_id) && file.wraps.contains_key(&new_id));
        assert!(
            file.open_as(a.vault_id(), old_id, Alg::P256, &old_secret, Anchor::OwnWrap)
                .is_err()
        );
        // The others follow; every member left is post-quantum.
        c.add(entry("after"));
        sync(&mut c, &mut bucket).unwrap();
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(names(&a), ["after"]);
        assert!(
            a.devices()
                .iter()
                .filter(|d| !d.is_removed())
                .all(|d| d.alg == kem::ALG_MLKEM768_P256)
        );
        assert_eq!(c.log_device(), new_id);
        // Nothing more to do.
        assert!(!c.prepare_rekey());
        c.apply_rekey(&fresh_key(), 9).unwrap();
        assert_eq!(c.epoch(), a.epoch());
    }

    /// The upload of a re-key went out, the save after it was lost: the
    /// old key has no wrap any more, the prepared one opens the copy.
    #[test]
    fn a_lost_save_after_a_rekey_is_recovered_through_the_new_wrap() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let (mut c, _) = p256_member(&mut a, &mut bucket, "Old laptop");
        sync(&mut c, &mut bucket).unwrap();
        assert!(c.prepare_rekey());
        let saved = c.clone();
        c.apply_rekey(&fresh_key(), 9).unwrap();
        bucket = Some(c.to_remote().unwrap());
        assert!(saved.open_remote(&stored(bucket.as_ref().unwrap())).is_err());
        let mut back = saved.rekeyed().unwrap();
        sync(&mut back, &mut bucket).unwrap();
        assert_eq!((back.device_id(), back.epoch()), (c.device_id(), c.epoch()));
        assert!(!back.needs_rekey() && back.rekeyed().is_none());
    }

    /// Removing a re-keyed device "with what it added" also finds what it
    /// added under its old key.
    #[test]
    fn what_a_device_added_before_its_rekey_goes_with_it() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let (mut c, _) = p256_member(&mut a, &mut bucket, "Old laptop");
        let x = pair(&mut c, &mut bucket, "Paired by the old laptop");
        rekey(&mut c, &mut bucket);
        sync(&mut a, &mut bucket).unwrap();
        let through: Vec<_> = a.added_through(c.device_id().unwrap()).iter().map(|d| d.id).collect();
        assert_eq!(through, [x.device_id().unwrap()]);
    }

    /// The KEM of a device's own key comes from its entry in the device
    /// list, never from a guess: an entry this build doesn't know stops
    /// uploads ("update Riegel") instead of being sealed to as something else.
    #[test]
    fn an_unknown_alg_stops_uploads_and_never_unlocks_as_another() {
        let mut bucket = None;
        let mut a = founder("Mac");
        sync(&mut a, &mut bucket).unwrap();
        let (_, public) = kem::generate();
        let mut newer = device("Newer", &public);
        newer.alg = "hpke-from-the-future".into();
        a.add_device(newer);
        assert!(matches!(a.to_remote(), Err(Error::UnsupportedDevice(n)) if n == "Newer"));
        // Its own entry naming an unknown KEM: no key is used at all.
        let mut me = a.clone();
        let my_id = me.device_id().unwrap();
        me.payload.devices.iter_mut().find(|d| d.id == my_id).unwrap().alg = "hpke-from-the-future".into();
        assert!(matches!(me.identity(), Err(Error::UnsupportedDevice(_))));
    }

    #[test]
    fn upload_carries_no_local_secrets() {
        let mut a = founder("Mac");
        a.add(entry("hunter"));
        let file = a.to_remote().unwrap();
        let json = serde_json::to_string(&file).unwrap();
        assert!(!json.contains("s3cret") && !json.contains("hunter"));
        let opened = a.open_remote(&file).unwrap();
        let shared = serde_json::to_string(&opened.payload).unwrap();
        let m = a.payload.member.as_ref().unwrap();
        assert!(!shared.contains("s3cret") && !shared.contains(&m.secret.0) && !shared.contains("member"));
        assert!(opened.payload.sync.is_none());
        assert!(a.up_to_date(&opened));
    }

    #[test]
    fn two_devices_converge_and_merge_device_lists() {
        let mut bucket = None;
        let mut a = founder("Mac");
        a.add(entry("base"));
        let mut b = pair(&mut a, &mut bucket, "Phone");
        assert_eq!(names(&b), ["base"]);
        a.add(entry("from a"));
        b.add(entry("from b"));
        sync(&mut a, &mut bucket).unwrap();
        sync(&mut b, &mut bucket).unwrap();
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(names(&a), ["base", "from a", "from b"]);
        assert_eq!(names(&a), names(&b));
        assert!(crate::devices::same(a.devices(), b.devices()));
        assert_eq!(a.devices().len(), 2);
        assert_eq!(bucket.as_ref().unwrap().wraps.len(), 2);
    }

    #[test]
    fn merge_with_device_lists_is_commutative_and_idempotent() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let mut b = pair(&mut a, &mut bucket, "Phone");
        let (_, public) = kem::generate();
        a.add_device(device("Laptop", &public));
        a.add(entry("a"));
        let phone = b.device_id().unwrap();
        // A removal in B's copy, an addition in A's.
        b.payload.devices[0].removed_at = Some(3);
        b.add(entry("b"));
        let (ap, bp) = (a.payload.shared(1), b.payload.shared(1));
        let mut a2 = founder("x");
        a2.payload = a.payload.clone();
        let mut b2 = founder("y");
        b2.payload = b.payload.clone();
        assert!(a2.merge(&bp).unwrap() && b2.merge(&ap).unwrap());
        assert!(a2.same_content(&b2.payload.shared(1)));
        assert!(!a2.merge(&bp).unwrap());
        assert!(a2.devices().iter().any(|d| d.id == phone));
        assert!(a2.devices()[0].is_removed() && b2.devices()[0].is_removed());
        assert_eq!(a2.devices().len(), 3);
    }

    #[test]
    fn a_removed_device_cannot_inject_rekey_or_readd_itself() {
        let mut bucket = None;
        let mut a = founder("Mac");
        a.add(entry("base"));
        let mut c = pair(&mut a, &mut bucket, "Laptop");
        // Offline from here on: never sees the removal.
        let mut stale = pair(&mut a, &mut bucket, "Stale tablet");
        let r_vault = pair(&mut a, &mut bucket, "Lost phone");
        let r = r_vault.device_id().unwrap();
        // R saw everything up to its removal: all keys so far, all public keys.
        sync(&mut c, &mut bucket).unwrap();
        let removal_epoch = a.epoch() + 1;
        rotate(&mut a, &mut bucket, &[r]);
        sync(&mut c, &mut bucket).unwrap();
        assert_eq!((a.epoch(), c.epoch()), (removal_epoch, removal_epoch));
        assert!(r_vault.open_remote(bucket.as_ref().unwrap()).is_err());

        let attack_epoch = removal_epoch + 5;
        let forge = |mut proofs: Option<Vec<u64>>| {
            let mut evil = founder("evil");
            evil.payload = r_vault.payload.clone();
            evil.add(entry("injected"));
            evil.rotate_sync(attack_epoch, &fresh_key(), &[], 1).unwrap();
            let mut file = evil.to_remote().unwrap();
            assert_eq!(file.wraps.len(), 4, "wrapped for every device it knew, itself included");
            if let Some(epochs) = proofs.take() {
                // Forge the missing proofs with the newest key R knows.
                let known = r_vault.sync_key(r_vault.epoch()).unwrap();
                let new = evil.sync_key(attack_epoch).unwrap();
                for m in epochs {
                    file.proofs
                        .insert(m, make_proof(&known, evil.vault_id(), m, attack_epoch, &new));
                }
            }
            file
        };
        for victim in [&a, &c] {
            // (a) a new key of its own, with and without forged proofs.
            expect(victim, &forge(None), Rejected::Unverified);
            expect(victim, &forge(Some(vec![removal_epoch])), Rejected::Unverified);
            expect(victim, &forge(Some((0..attack_epoch).collect())), Rejected::Unverified);
            // (b) entries under the last key it knew: older than the removal.
            let mut old = founder("evil");
            old.payload = r_vault.payload.clone();
            old.add(entry("injected"));
            expect(
                victim,
                &old.to_remote().unwrap(),
                Rejected::Rollback {
                    remote: removal_epoch - 1,
                    local: removal_epoch,
                },
            );
            // ... relabelled as the current epoch: does not decrypt.
            let mut relabelled = old.to_remote().unwrap();
            relabelled.epoch = removal_epoch;
            expect(victim, &relabelled, Rejected::Undecryptable);
        }
        // (c) re-adding itself: even a list that a member merged would keep the removal.
        let mut readd = r_vault.payload.clone();
        readd.entries.clear();
        let mut a_copy = founder("x");
        a_copy.payload = a.payload.clone();
        a_copy.merge(&readd).unwrap();
        assert!(a_copy.devices().iter().find(|d| d.id == r).unwrap().is_removed());

        // G5, pinned: a device that has not seen the removal is deceived.
        assert_eq!(stale.epoch(), removal_epoch - 1);
        let forged = forge(None);
        let opened = stale
            .open_remote(&forged)
            .expect("a stale device accepts the removed device's key");
        stale.accept(&opened).unwrap();
        assert!(names(&stale).contains(&"injected".to_string()));
        // ... and what it then uploads is still refused by up-to-date devices.
        let relayed = stale.to_remote().unwrap();
        expect(&a, &relayed, Rejected::Unverified);
    }

    #[test]
    fn hostile_bucket_copies_are_refused_without_changes() {
        let mut bucket = None;
        let mut a = founder("Mac");
        a.add(entry("base"));
        let mut b = pair(&mut a, &mut bucket, "Phone");
        let old = bucket.clone().unwrap();
        rotate(&mut a, &mut bucket, &[]);
        sync(&mut b, &mut bucket).unwrap();
        let good = bucket.clone().unwrap();
        let v = b.epoch();

        // Rollback to an older valid copy.
        expect(
            &b,
            &old,
            Rejected::Rollback {
                remote: v - 1,
                local: v,
            },
        );
        // Garbage with a huge epoch and no wrap for this device.
        let mut huge = good.clone();
        huge.epoch = 1 << 60;
        huge.wraps.clear();
        expect(&b, &huge, Rejected::NoWrap);
        // ... or with its wrap, which is bound to the real epoch.
        let mut huge = good.clone();
        huge.epoch = 1 << 60;
        expect(&b, &huge, Rejected::NoWrap);
        // Missing wrap at a newer epoch.
        rotate(&mut a, &mut bucket, &[]);
        let mut no_wrap = bucket.clone().unwrap();
        no_wrap.wraps.remove(&b.device_id().unwrap());
        expect(&b, &no_wrap, Rejected::NoWrap);
        let mut no_proof = bucket.clone().unwrap();
        no_proof.proofs.clear();
        expect(&b, &no_proof, Rejected::Unverified);
        // Truncated / malformed fields at the current epoch.
        let mut truncated = good.clone();
        truncated.data.truncate(10);
        expect(&b, &truncated, Rejected::Malformed);
        let mut garbage = good.clone();
        garbage.data = "!!".into();
        expect(&b, &garbage, Rejected::Malformed);
        let mut zero = good.clone();
        zero.epoch = 0;
        expect(&b, &zero, Rejected::Malformed);
        let mut other_vault = good.clone();
        other_vault.vault_id = Uuid::new_v4();
        expect(&b, &other_vault, Rejected::Undecryptable);
        assert!(matches!(
            RemoteFile::parse(b"{\"version\":3}"),
            Err(Error::Remote(Rejected::Malformed))
        ));
        assert!(matches!(
            RemoteFile::parse(b"{\"version\":3,\"vault_id\":\"x\",\"data\":\"\",\"epoch\":99999999999999999999999}"),
            Err(Error::Remote(Rejected::Malformed))
        ));
        let mut v2 = good.clone();
        v2.version = 2;
        expect(&b, &v2, Rejected::Rollback { remote: 0, local: v });
        let mut newer = good.clone();
        newer.version = 5;
        assert!(matches!(b.open_remote(&newer), Err(Error::Version(5))));
        // Still fine with the real thing.
        sync(&mut b, &mut bucket).unwrap();
        assert_eq!(b.epoch(), v + 1);
    }

    #[test]
    fn a_device_offline_across_rotations_catches_up() {
        let mut bucket = None;
        let mut a = founder("Mac");
        a.add(entry("base"));
        let mut b = pair(&mut a, &mut bucket, "Offline phone");
        assert_eq!(b.epoch(), 1);
        rotate(&mut a, &mut bucket, &[]);
        // Joined after B went offline; rotates itself.
        let mut d = pair(&mut a, &mut bucket, "New laptop");
        rotate(&mut d, &mut bucket, &[]);
        d.add(entry("from d"));
        sync(&mut d, &mut bucket).unwrap();
        rotate(&mut a, &mut bucket, &[]);
        assert_eq!(a.epoch(), 4);
        sync(&mut b, &mut bucket).unwrap();
        assert_eq!(b.epoch(), 4);
        assert_eq!(names(&b), ["base", "from d"]);
        assert_eq!(b.payload.sync_keys.len(), 4);
    }

    #[test]
    fn a_lost_local_save_after_a_rotation_is_recovered_through_the_own_wrap() {
        let mut bucket = None;
        let mut a = founder("Mac");
        sync(&mut a, &mut bucket).unwrap();
        let mut rotated = founder("x");
        rotated.payload = a.payload.clone();
        rotated.rotate_sync(2, &fresh_key(), &[], 1).unwrap();
        bucket = Some(rotated.to_remote().unwrap());
        drop(rotated); // the save never happened
        assert_eq!(a.epoch(), 1);
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(a.epoch(), 2);
    }

    #[test]
    fn a_new_device_trusts_only_its_anchor() {
        let mut bucket = None;
        let mut a = founder("Mac");
        sync(&mut a, &mut bucket).unwrap();
        let (secret, public) = kem::generate();
        let d = device("Phone", &public);
        let id = d.id;
        a.add_device(d);
        sync(&mut a, &mut bucket).unwrap();
        let anchor = Anchor::KeyHash {
            epoch: 1,
            hash: a.sync_key_hash().unwrap(),
        };
        // A rotation between approval and pickup is followed through its proof.
        rotate(&mut a, &mut bucket, &[]);
        let file = bucket.clone().unwrap();
        assert_eq!(
            file.open_as(a.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
                .unwrap()
                .epoch(),
            2
        );
        let wrong = Anchor::KeyHash {
            epoch: 1,
            hash: [0; 32],
        };
        assert!(matches!(
            file.open_as(a.vault_id(), id, Alg::MlKem768P256, &secret, wrong),
            Err(Error::Remote(Rejected::Unverified))
        ));
        let mut no_proof = file.clone();
        no_proof.proofs.clear();
        assert!(
            no_proof
                .open_as(a.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
                .is_err()
        );
        // Someone else's copy with a wrap for this key but another key history.
        let mut evil = founder("evil");
        evil.payload.vault_id = a.vault_id();
        evil.add_device(device("Phone", &public));
        evil.payload.devices.last_mut().unwrap().id = id;
        evil.rotate_sync(3, &fresh_key(), &[], 1).unwrap();
        assert!(
            evil.to_remote()
                .unwrap()
                .open_as(a.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
                .is_err()
        );
    }

    /// A removed device R knows the key of the epoch before its removal. It
    /// forges a copy at that epoch that changes the device list; a stale
    /// device S accepts it (G5), then the real copy of the next epoch. The
    /// membership change must not survive into that epoch.
    #[test]
    fn forged_membership_from_before_a_removal_does_not_cross_into_the_next_epoch() {
        for variant in ["add", "remove"] {
            let mut bucket = None;
            let mut a = founder("Mac");
            let mut stale = pair(&mut a, &mut bucket, "Stale tablet");
            let mut d = pair(&mut a, &mut bucket, "Honest laptop");
            let r_vault = pair(&mut a, &mut bucket, "Lost phone");
            let (r, d_id) = (r_vault.device_id().unwrap(), d.device_id().unwrap());
            sync(&mut stale, &mut bucket).unwrap();
            let n = a.epoch();
            assert_eq!(stale.epoch(), n);
            rotate(&mut a, &mut bucket, &[r]);
            let honest = bucket.clone().unwrap();

            let mut forged = r_vault.clone();
            let (_, x_public) = kem::generate();
            let x = device("X", &x_public);
            let x_id = x.id;
            match variant {
                "add" => forged.add_device(x),
                _ => {
                    forged
                        .payload
                        .devices
                        .iter_mut()
                        .find(|dv| dv.id == d_id)
                        .unwrap()
                        .removed_at = Some(1)
                }
            }
            let mut fake = Some(forged.to_remote().unwrap());
            // G5: the stale device takes it.
            sync(&mut stale, &mut fake).unwrap();
            // Then the real next epoch, and it uploads.
            let mut bucket = Some(honest.clone());
            if variant == "remove" {
                // The forged removal is permanent on the stale device, so the
                // real copy (which "undoes" it) is refused: the stale device
                // is stuck and must be paired again, but uploads nothing.
                expect(&stale, &honest, Rejected::Unverified);
                assert_eq!(stale.epoch(), n);
                sync(&mut a, &mut bucket).unwrap();
                sync(&mut d, &mut bucket).unwrap();
                assert!(bucket.as_ref().unwrap().wraps.contains_key(&d_id));
                continue;
            }
            sync(&mut stale, &mut bucket).unwrap();
            assert_eq!(stale.epoch(), n + 1, "{variant}");
            let file = bucket.clone().unwrap();
            assert!(!file.wraps.contains_key(&x_id), "{variant}: X got a wrap");
            assert!(file.wraps.contains_key(&d_id), "{variant}: D lost its wrap");
            assert!(!file.wraps.contains_key(&r), "{variant}: R got a wrap");
            // Up-to-date devices see an unchanged membership.
            sync(&mut a, &mut bucket).unwrap();
            sync(&mut d, &mut bucket).unwrap();
            for v in [&a, &d, &stale] {
                assert!(v.devices().iter().all(|dv| dv.id != x_id), "{variant}");
                assert!(
                    !v.devices().iter().find(|dv| dv.id == d_id).unwrap().is_removed(),
                    "{variant}"
                );
                assert!(
                    v.devices().iter().find(|dv| dv.id == r).unwrap().is_removed(),
                    "{variant}"
                );
            }
        }
    }

    /// Devices a removed device added keep their wraps unless removed with it.
    #[test]
    fn devices_added_by_a_removed_device_are_found_and_can_go_with_it() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let mut r = pair(&mut a, &mut bucket, "Lost phone");
        let x = pair(&mut r, &mut bucket, "Paired by the phone");
        let y = pair(&mut r, &mut bucket, "Kit-like");
        let z = {
            let mut xv = x.clone();
            pair(&mut xv, &mut bucket, "Added in turn")
        };
        sync(&mut a, &mut bucket).unwrap();
        let r_id = r.device_id().unwrap();
        let mut through: Vec<_> = a.added_through(r_id).iter().map(|d| d.id).collect();
        through.sort();
        let mut expected = vec![x.device_id().unwrap(), y.device_id().unwrap(), z.device_id().unwrap()];
        expected.sort();
        assert_eq!(through, expected);

        // Removing R alone: they keep their wraps.
        let mut alone = a.clone();
        alone.rotate_sync(alone.epoch() + 1, &fresh_key(), &[r_id], 1).unwrap();
        let file = alone.to_remote().unwrap();
        assert!(!file.wraps.contains_key(&r_id));
        assert!(expected.iter().all(|id| file.wraps.contains_key(id)));
        // With them: nobody of R's tree has a wrap.
        let mut all = expected.clone();
        all.push(r_id);
        a.rotate_sync(a.epoch() + 1, &fresh_key(), &all, 1).unwrap();
        let file = a.to_remote().unwrap();
        assert!(all.iter().all(|id| !file.wraps.contains_key(id)));
        assert!(a.added_through(r_id).is_empty(), "removed ones are not listed");
    }

    /// Turning sync off (also after removing this device) keeps no key of
    /// the synced vault in the local file.
    #[test]
    fn leaving_sync_drops_every_sync_secret_from_the_file() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let mut b = pair(&mut a, &mut bucket, "Laptop");
        rotate(&mut a, &mut bucket, &[]);
        sync(&mut b, &mut bucket).unwrap();
        let secret = b.payload.member.as_ref().unwrap().secret.0.clone();
        let keys: Vec<String> = b.payload.sync_keys.iter().map(|k| k.key.0.clone()).collect();
        assert_eq!(keys.len(), 2);
        b.leave_sync();
        let file = b.to_file().unwrap();
        let json = crypto::encryption::decrypt_secret_with_aad(&file.data, b.key(), super::super::DATA_AAD).unwrap();
        assert!(!json.contains(&secret));
        assert!(keys.iter().all(|k| !json.contains(k.as_str())));
        assert!(!json.contains("s3cret") && !json.contains("\"member\""));
        assert_eq!(b.membership(), super::super::Membership::Off);
    }

    /// A member R swaps honest device D's public key for one of its own
    /// (same id, same name) before its removal. Every device that knows D
    /// must refuse that copy, at the same epoch and inside a new epoch.
    #[test]
    fn a_device_entry_can_not_be_changed_once_known() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let d = pair(&mut a, &mut bucket, "Honest laptop");
        let mut r = pair(&mut a, &mut bucket, "Lost phone");
        sync(&mut r, &mut bucket).unwrap();
        let d_id = d.device_id().unwrap();
        let (_, evil_public) = kem::generate();
        let swap = |v: &mut Vault| {
            let dv = v.payload.devices.iter_mut().find(|dv| dv.id == d_id).unwrap();
            dv.kem_pub = B64.encode(&evil_public);
        };
        // Same epoch.
        let mut same = r.clone();
        swap(&mut same);
        let file = same.to_remote().unwrap();
        expect(&a, &file, Rejected::Unverified);
        // Inside a new epoch's list (R rotates before it is removed).
        let mut next = r.clone();
        swap(&mut next);
        next.rotate_sync(next.epoch() + 1, &fresh_key(), &[], 1).unwrap();
        expect(&a, &next.to_remote().unwrap(), Rejected::Unverified);
        // Other immutable fields too.
        // (`alg`: a copy with another one can't even be built by this version.)
        for field in ["name", "added_by", "added_at"] {
            let mut changed = r.clone();
            let dv = changed.payload.devices.iter_mut().find(|dv| dv.id == d_id).unwrap();
            match field {
                "name" => dv.name = "Honest laptop ".into(),
                "added_by" => dv.added_by = Some(Uuid::new_v4()),
                _ => dv.added_at += 1,
            }
            expect(&a, &changed.to_remote().unwrap(), Rejected::Unverified);
        }
        // A copy that forgets a removal this device knows is refused too.
        let mut removed = a.clone();
        removed
            .rotate_sync(removed.epoch() + 1, &fresh_key(), &[r.device_id().unwrap()], 7)
            .unwrap();
        let mut forgot = removed.clone();
        forgot
            .payload
            .devices
            .iter_mut()
            .find(|dv| Some(dv.id) == r.device_id())
            .unwrap()
            .removed_at = None;
        expect(&removed, &forgot.to_remote().unwrap(), Rejected::Unverified);
        // A legitimate removal is still accepted, same epoch and new epoch.
        let mut d2 = d.clone();
        let opened = d2.open_remote(&removed.to_remote().unwrap()).unwrap();
        d2.accept(&opened).unwrap();
        assert!(
            d2.devices()
                .iter()
                .find(|dv| Some(dv.id) == r.device_id())
                .unwrap()
                .is_removed()
        );
        let mut marked = a.clone();
        marked
            .payload
            .devices
            .iter_mut()
            .find(|dv| Some(dv.id) == r.device_id())
            .unwrap()
            .removed_at = Some(3);
        let mut a2 = a.clone();
        let opened = a2.open_remote(&marked.to_remote().unwrap()).unwrap();
        a2.accept(&opened).unwrap();
        assert!(
            a2.devices()
                .iter()
                .find(|dv| Some(dv.id) == r.device_id())
                .unwrap()
                .is_removed()
        );
    }

    /// A list with one device id twice (the second record with another key)
    /// is refused by members and by new devices alike.
    #[test]
    fn a_device_id_twice_is_refused() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let d = pair(&mut a, &mut bucket, "Laptop");
        let d_id = d.device_id().unwrap();
        let (_, evil) = kem::generate();
        let mut twin = device("Laptop", &evil);
        twin.id = d_id;
        let mut forged = a.clone();
        forged.payload.devices.push(twin);
        let file = forged.to_remote().unwrap();
        expect(&a, &file, Rejected::Unverified);
        expect(&d, &file, Rejected::Unverified);
        // A new device trusting only its wrap (recovery kit) too.
        let (_, d_secret) = d.identity().unwrap();
        assert!(matches!(
            file.open_as(a.vault_id(), d_id, Alg::MlKem768P256, &d_secret, Anchor::OwnWrap),
            Err(Error::Remote(Rejected::Unverified)) | Err(Error::Remote(Rejected::NoWrap))
        ));
    }

    /// Migration: once a device has seen format 4, a format 3 copy is an
    /// old object put back.
    #[test]
    fn a_version_3_copy_after_the_upgrade_is_a_rollback() {
        let mut a = founder("a");
        let mut bucket = None;
        a.add(entry("one"));
        sync(&mut a, &mut bucket).unwrap();
        let opened = a.open_remote(&stored(bucket.as_ref().unwrap())).unwrap();
        // Seeing format 4 is saved even when nothing else changed.
        assert!(a.accept(&opened).unwrap());
        let old = format3_copy(&a, &[]);
        // Classified in verification, so sync and repair agree.
        assert!(matches!(
            a.open_remote(&old),
            Err(Error::Remote(Rejected::Rollback { .. }))
        ));
    }

    /// A4: a repair of the epoch a device held merges by union there; a
    /// device further behind applies the advance rule.
    #[test]
    fn a_repair_keeps_the_ops_of_devices_at_the_replaced_epoch() {
        let mut a = founder("a");
        let mut bucket = None;
        sync(&mut a, &mut bucket).unwrap();
        let mut b = pair(&mut a, &mut bucket, "b");
        let mut c = pair(&mut a, &mut bucket, "c");
        sync(&mut a, &mut bucket).unwrap();
        // C syncs an entry that B gets and A never sees; then C is gone.
        c.add(entry("from c"));
        sync(&mut c, &mut bucket).unwrap();
        sync(&mut b, &mut bucket).unwrap();
        // A repairs from its own log.
        let replaced = a.epoch();
        a.rotate_sync(replaced + 1, &fresh_key(), &[], 9).unwrap();
        a.set_repaired_from(replaced);
        bucket = Some(a.to_remote().unwrap());
        // B held the replaced epoch: it merges, sets nothing aside, and
        // uploads C's entry again.
        sync(&mut b, &mut bucket).unwrap();
        assert!(names(&b).contains(&"from c".to_owned()));
        assert!(b.set_aside().is_empty());
        sync(&mut a, &mut bucket).unwrap();
        assert!(names(&a).contains(&"from c".to_owned()));
    }

    fn format3_copy(v: &Vault, entries: &[crate::Entry]) -> RemoteFile {
        v.to_remote_format3(entries).unwrap()
    }

    /// This vault as a format 3 device: `entries` converted locally (own).
    fn as_format3(v: &mut Vault, entries: &[crate::Entry]) {
        v.payload.ops.clear();
        v.payload.pending.clear();
        v.payload.format_seen = 3;
        v.payload.entries = entries
            .iter()
            .map(|e| crate::log::LegacyEntry(serde_json::to_value(e).unwrap()))
            .collect();
        let vault_id = v.vault_id();
        let ops = Vault::converted(vault_id, &mut v.payload).unwrap();
        let own = ops.iter().map(|o| o.id).collect();
        v.set_log(ops, own);
    }

    fn legacy(name: &str, password: &str, at: u64, id: Uuid) -> crate::Entry {
        let mut input = entry(name);
        input.password = password.into();
        let mut e = crate::Entry::new(input);
        e.id = id;
        e.updated_at = at;
        e
    }

    /// Migration: a format 3 synced vault is upgraded in place by the first
    /// device that syncs with this build; another device converts its own
    /// state the same way and merges; nobody pairs again, and the newer
    /// version of an entry wins.
    #[test]
    fn a_v3_vault_is_upgraded_in_place_and_others_merge() {
        let mut a = founder("a");
        let mut bucket = None;
        sync(&mut a, &mut bucket).unwrap();
        let mut b = pair(&mut a, &mut bucket, "b");
        sync(&mut a, &mut bucket).unwrap();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let synced = [legacy("one", "p1", 1_000_000, one), legacy("two", "p2", 1_000_000, two)];
        // Both devices hold the synced format 3 state; B also an unsynced edit.
        as_format3(&mut a, &synced);
        as_format3(
            &mut b,
            &[synced[0].clone(), legacy("two", "edited on b", 2_000_000, two)],
        );
        bucket = Some(format3_copy(&a, &synced));
        // A upgrades in place: same epoch, version 4.
        let epoch = a.epoch();
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(bucket.as_ref().unwrap().version, REMOTE_VERSION);
        assert_eq!(bucket.as_ref().unwrap().epoch, epoch);
        // B follows: converts, merges, uploads its edit; A gets it.
        sync(&mut b, &mut bucket).unwrap();
        sync(&mut a, &mut bucket).unwrap();
        for v in [&a, &b] {
            assert_eq!(v.entries().len(), 2, "identical conversions deduped");
            assert_eq!(v.get(two).unwrap().password, "edited on b", "the newer version wins");
            assert!(v.set_aside().is_empty());
        }
        assert!(a.same_content(&b.payload.shared(b.epoch())));
    }

    /// Only a re-key links two entries: an entry that claims to replace an
    /// active device (a member can write any new entry) neither redirects a
    /// removal of that device nor pulls in what it added.
    #[test]
    fn an_entry_that_claims_to_replace_an_active_device_is_not_its_rekey() {
        let mut bucket = None;
        let mut a = founder("Mac");
        let b = pair(&mut a, &mut bucket, "Laptop");
        let mut m = pair(&mut a, &mut bucket, "Phone");
        let (mut p, _) = p256_member(&mut a, &mut bucket, "Old");
        let (a_id, b_id, m_id, p_old) = (
            a.device_id().unwrap(),
            b.device_id().unwrap(),
            m.device_id().unwrap(),
            p.device_id().unwrap(),
        );
        rekey(&mut p, &mut bucket);
        sync(&mut m, &mut bucket).unwrap();
        let decoy = |replaces: Uuid, removed: bool| {
            let (_, public) = kem::generate();
            let mut d = device("Phone", &public);
            d.added_by = Some(replaces);
            d.replaces = Some(replaces);
            d.removed_at = removed.then_some(9);
            d
        };
        let removed_decoy = decoy(m_id, true);
        let active_decoy = decoy(m_id, false);
        let pulls_in = decoy(a_id, false);
        let pulls_in_id = pulls_in.id;
        for d in [removed_decoy, active_decoy, pulls_in] {
            m.add_device(d);
        }
        sync(&mut m, &mut bucket).unwrap();
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(a.successor(m_id), m_id, "the removal targets the device itself");
        assert_eq!(a.successor(p_old), p.device_id().unwrap(), "a real re-key is followed");
        let added: Vec<Uuid> = a.added_through(pulls_in_id).iter().map(|d| d.id).collect();
        assert!(!added.contains(&b_id), "{added:?}");
    }

    /// A device still on format 3 that upgrades only after the copy moved to
    /// a new epoch (a re-key or a removal): its stale converted entries lose
    /// to newer ones by time, as in format 3, instead of being re-issued
    /// over them.
    #[test]
    fn a_format_3_device_upgrading_after_a_new_epoch_keeps_newer_edits() {
        for rekeyed in [false, true] {
            let mut bucket = None;
            let mut a = founder("a");
            sync(&mut a, &mut bucket).unwrap();
            let mut b = pair(&mut a, &mut bucket, "b");
            let (mut c, _) = p256_member(&mut a, &mut bucket, "c");
            sync(&mut b, &mut bucket).unwrap();
            sync(&mut c, &mut bucket).unwrap();
            let one = Uuid::new_v4();
            let new = legacy("one", "new", 3_000_000, one);
            // B missed the edit; C has it and upgrades the copy first.
            as_format3(&mut b, &[legacy("one", "old", 1_000_000, one)]);
            as_format3(&mut c, std::slice::from_ref(&new));
            bucket = Some(format3_copy(&c, std::slice::from_ref(&new)));
            sync(&mut c, &mut bucket).unwrap();
            if rekeyed {
                rekey(&mut c, &mut bucket);
            } else {
                rotate(&mut c, &mut bucket, &[]);
            }
            sync(&mut b, &mut bucket).unwrap();
            sync(&mut c, &mut bucket).unwrap();
            for v in [&b, &c] {
                assert_eq!(v.get(one).unwrap().password, "new", "rekeyed: {rekeyed}");
            }
        }
    }

    /// Pairing against a format 3 copy: the new device gets its entries
    /// (converted before the shared part is taken).
    #[test]
    fn a_device_paired_against_a_format_3_copy_gets_its_entries() {
        let mut a = founder("a");
        let mut bucket = None;
        sync(&mut a, &mut bucket).unwrap();
        let one = legacy("one", "p1", 1_000_000, Uuid::new_v4());
        as_format3(&mut a, std::slice::from_ref(&one));
        bucket = Some(format3_copy(&a, std::slice::from_ref(&one)));
        // Pairing minus the transport: the approver adds the device at the
        // same epoch; the new device opens the copy through its anchor.
        let (secret, public) = kem::generate();
        let d = device("b", &public);
        let id = d.id;
        a.add_device(d);
        let mut legacy_copy = a.to_remote_format3(std::slice::from_ref(&one)).unwrap();
        legacy_copy.wraps = a.to_remote().unwrap().wraps;
        let anchor = Anchor::KeyHash {
            epoch: a.epoch(),
            hash: a.sync_key_hash().unwrap(),
        };
        let opened = legacy_copy
            .open_as(a.vault_id(), id, Alg::MlKem768P256, &secret, anchor)
            .unwrap();
        let b = Vault::from_remote(&opened, config(), id, &secret, "pw", fast()).unwrap();
        assert_eq!(names(&b), ["one"]);
        let _ = bucket;
    }

    /// An empty format 3 copy is still upgraded (the copy's version counts
    /// for "up to date").
    #[test]
    fn an_empty_format_3_copy_is_upgraded() {
        let mut a = founder("a");
        let mut bucket = None;
        sync(&mut a, &mut bucket).unwrap();
        as_format3(&mut a, &[]);
        bucket = Some(format3_copy(&a, &[]));
        sync(&mut a, &mut bucket).unwrap();
        assert_eq!(bucket.unwrap().version, REMOTE_VERSION);
    }

    /// Verification refuses a format 3 copy with an invalid entry.
    #[test]
    fn a_format_3_copy_with_an_invalid_entry_is_malformed() {
        let mut a = founder("a");
        let mut bucket = None;
        sync(&mut a, &mut bucket).unwrap();
        a.payload.format_seen = 3;
        let bad = [serde_json::json!({"id": "not a uuid"})];
        expect(&a, &a.to_remote_format3(&bad).unwrap(), Rejected::Malformed);
        // Parses as an entry, but cannot convert (an empty field name):
        // verification uses the conversion itself, so it is refused too.
        let empty_name = [serde_json::json!({
            "id": Uuid::new_v4(), "name": "x", "url": null, "username": "", "password": "", "": "?"
        })];
        expect(&a, &a.to_remote_format3(&empty_name).unwrap(), Rejected::Malformed);
    }
}
