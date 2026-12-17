//! End-to-end-encrypted sync through an S3 bucket: one object per vault,
//! `<prefix><vault id>.json`, in the format of `riegel_core::RemoteFile`
//! (version 3: per-device key wraps, see `docs/sync-protocol.md`). Every
//! device verifies and merges the remote copy into its own and writes back
//! with a conditional PUT, so concurrent writers retry instead of
//! overwriting each other. Blocking HTTP; no vault lock is held across a
//! request.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use riegel_core::kem;
use riegel_core::{
    Device, Membership, Rejected, RemoteFile, SyncConfig, Vault, VaultFile, VaultKey, new_key, now_ms, side_file,
};
use rusty_s3::{Credentials, S3Action, UrlStyle};
use uuid::Uuid;

use crate::store::VaultStore;

pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);
/// How long a signed request URL stays valid.
const SIGNED_FOR: Duration = Duration::from_secs(60);
const MAX_OBJECT_BYTES: u64 = 16 * 1024 * 1024;
const ATTEMPTS: usize = 5;

/// What a sync did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// Changes from the remote copy were merged into the local vault.
    pub pulled: bool,
    /// The remote copy was updated.
    pub pushed: bool,
}

/// The synced copy is gone although this device has synced before (deleted
/// by someone with bucket access, or the bucket was emptied). Nothing was
/// uploaded: a device never re-creates it on its own (`riegel sync repair`
/// does, on request).
#[derive(Debug)]
pub struct RemoteMissing;

impl std::fmt::Display for RemoteMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the synced copy is missing from the bucket although this device synced it before; nothing was \
             uploaded — keep this vault",
        )
    }
}

impl std::error::Error for RemoteMissing {}

/// The object in the bucket is larger than any vault copy can be (16 MiB);
/// it was not downloaded further. Nothing was changed or uploaded. Carries
/// the ETag of that very response and its first bytes, so a repair can
/// tell the format version and replace exactly what was seen.
#[derive(Debug, Default)]
pub struct RemoteTooLarge {
    pub(crate) etag: String,
    pub(crate) start: Vec<u8>,
}

impl std::fmt::Display for RemoteTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "the synced copy in the bucket is larger than 16 MiB, so it is no vault copy; nothing was changed or \
             uploaded — keep this vault",
        )
    }
}

impl std::error::Error for RemoteTooLarge {}

/// `sync init` found a synced copy of this vault already in the bucket.
#[derive(Debug)]
pub struct AlreadySynced;

impl std::fmt::Display for AlreadySynced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "this vault already has a synced copy in this bucket and prefix: pair this device from one of the \
             vault's devices instead (`riegel sync pair` there, `riegel sync join` here into a new vault)",
        )
    }
}

impl std::error::Error for AlreadySynced {}

/// [`init`] saved the settings, but the first upload after them failed:
/// sync is set up. Test with `anyhow::Error::is::<FirstSyncFailed>()`.
#[derive(Debug)]
pub struct FirstSyncFailed;

impl std::fmt::Display for FirstSyncFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sync is set up, but the first sync failed — run `riegel sync` to retry")
    }
}

impl std::error::Error for FirstSyncFailed {}

/// A downloaded object that is not even a vault copy.
fn parse(body: &[u8]) -> Result<RemoteFile> {
    Ok(RemoteFile::parse(body)?)
}

/// Pulls the remote copy, verifies and merges it in, and pushes the result
/// if it differs. Never pushes over a copy it did not accept.
///
/// A vault still synced with a version 2 shared key is upgraded here (see
/// [`upgrade`]); `device_name` names this device then. A device whose own
/// key is P-256 is re-keyed in the same upload (see `run_noting`).
pub fn sync(store: &VaultStore, key: &VaultKey) -> Result<Summary> {
    let _sync = SyncLock::take(store)?;
    let mut pending = None;
    let rekey = (new_key(), now_ms());
    let result = run_noting(store, key, &mut None, &mut || {}, &mut pending, Some(&rekey));
    // Also when the sync failed; its result stays the one returned.
    if let Some((config, offers)) = pending {
        crate::pairing::clean_up_expired(store, key, &config, &offers);
    }
    result
}

/// Turns sync off: waits for a running sync, then forgets the settings,
/// this device's sync keys and identity (see `Vault::leave_sync`). The
/// remote copy and the other devices are not touched; this device stays in
/// their device list until removed there.
pub fn disable(store: &VaultStore, vault: &mut Vault) -> Result<()> {
    let _sync = SyncLock::take(store)?;
    store.modify(vault, |v| {
        v.leave_sync();
        Ok(())
    })
}

/// Held by every sync, `init`, rotation, pairing approval and `disable` for
/// its whole run, PUT included: a separate file from the vault lock, so
/// edits are never blocked by a slow network. Always taken before the vault
/// lock, never while holding it.
pub(crate) struct SyncLock(#[allow(dead_code)] std::fs::File);

impl SyncLock {
    pub(crate) fn take(store: &VaultStore) -> Result<Self> {
        let path = side_file(store.path(), "sync-lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(Self(file))
    }
}

/// A change that goes out with the next upload and is saved locally only
/// once that upload succeeded (rotation, a new device, …). Applied to a
/// copy of the vault for the upload, then again to the reloaded vault.
pub(crate) type Change<'a> = Option<&'a mut dyn FnMut(&mut Vault) -> Result<()>>;

/// The sync itself; the caller holds the [`SyncLock`]. `after_get` runs
/// between fetching and merging (tests use it to change things in between).
pub(crate) fn run(
    store: &VaultStore,
    key: &VaultKey,
    change: &mut Change<'_>,
    after_get: &mut dyn FnMut(),
) -> Result<Summary> {
    run_noting(store, key, change, after_get, &mut None, None)
}

/// [`run`], also handing out the settings and pending pairing offers it
/// read anyway (only if there are any), so the cleanup needs no extra load.
fn run_noting(
    store: &VaultStore,
    key: &VaultKey,
    change: &mut Change<'_>,
    after_get: &mut dyn FnMut(),
    pending: &mut Option<(SyncConfig, Vec<riegel_core::PendingOffer>)>,
    rekey: Option<&(VaultKey, u64)>,
) -> Result<Summary> {
    let mut pulled = false;
    // A create-only PUT after a 403 found the object: from then on a 403 is
    // a real permission problem.
    let mut exists = false;
    for _ in 0..ATTEMPTS {
        // The settings live in the encrypted vault, so read them each round.
        let local = unlock(store, key)?;
        let config = local
            .sync_config()
            .context("sync is not set up — run `riegel sync init`")?
            .clone();
        *pending = (!local.pending_offers().is_empty()).then(|| (config.clone(), local.pending_offers().to_vec()));
        let vault_id = local.vault_id();
        drop(local);
        let bucket = Bucket::new(&config)?;
        let object = config.object_key(vault_id);
        let got = bucket.get(&object)?;
        after_get();

        // Verify and merge under the vault lock, against the file as it is now.
        let mut forbidden = false;
        let (body, condition, upgrading, rekeying, uploaded) = {
            let _lock = VaultFile::lock(store.path())?;
            let mut vault = unlock(store, key)?;
            match vault.sync_config() {
                // Turned off meanwhile (only by bypassing the sync lock, e.g. an older build).
                None => return Ok(Summary { pulled, pushed: false }),
                Some(now) if *now != config || vault.vault_id() != vault_id => continue,
                Some(_) => {}
            }
            let mut changed = false;
            let mut up_to_date = false;
            // With `rekey` (the sync key and time of its rotation): a device
            // whose own key is P-256 replaces it in this very upload, so
            // nothing it has to upload goes out under the old key first. The
            // new identity is saved before the upload (with the merge below).
            let mut rekeying = false;
            let (outgoing, condition, upgrading) = match vault.membership() {
                Membership::Off => unreachable!("sync settings checked above"),
                Membership::Legacy => {
                    if change.is_some() {
                        // The upgrade must go out alone: a rotation or new
                        // device on top would be saved but never uploaded.
                        bail!("this vault still syncs with a version 2 key — run `riegel sync` first to upgrade it");
                    }
                    // The new identity is saved before anything is uploaded
                    // (with the merge below), never only after.
                    changed = vault.prepare_upgrade(&default_device_name());
                    let condition = match &got {
                        Got::Object(body, etag) => {
                            // The version first, on its own: a newer
                            // envelope may not parse as this one.
                            refuse_newer(body)?;
                            let file = parse(body)?;
                            // Version 3 or 4: a per-device copy (format 3 from
                            // a build before the change log, or this one).
                            if file.version >= 3 {
                                // Upgraded already: by this device, if its own
                                // wrap opens it (the save after that upload was
                                // lost); else by another one.
                                let mut mine = vault.upgraded().context("no prepared upgrade")?;
                                let opened = mine.open_remote(&file).map_err(|_| Rejected::NeedsPairing)?;
                                mine.accept(&opened)?;
                                mine.to_file()?.save(store.path())?;
                                pulled = true;
                                continue;
                            }
                            let payload = vault.open_legacy(&file)?;
                            changed |= vault.merge(&payload)?;
                            Cond::Matches(etag.clone())
                        }
                        Got::Missing => Cond::Absent,
                        Got::Forbidden => return Err(http_error("GET", 403)),
                    };
                    (vault.upgraded().context("no prepared upgrade")?, condition, true)
                }
                Membership::Member { .. } => {
                    let condition = match &got {
                        Got::Object(body, etag) => {
                            let file = parse(body)?;
                            let (opened, rekeyed) = match vault.open_remote(&file) {
                                Ok(opened) => (opened, false),
                                // A re-key went out but its local save was lost:
                                // the old key has no wrap any more, the new one has.
                                Err(e) => match vault.rekeyed().and_then(|v| Some((v.open_remote(&file).ok()?, v))) {
                                    Some((opened, mine)) => {
                                        vault = mine;
                                        (opened, true)
                                    }
                                    None => return Err(e.into()),
                                },
                            };
                            changed = vault.accept(&opened)? || rekeyed;
                            // W4 and the set-aside expiry, by this device's clock.
                            let now = now_ms() / 1000;
                            // Housekeeping never stops a sync.
                            changed |= vault.write_due_purges(now).unwrap_or(false);
                            changed |= vault.expire_set_aside(now);
                            rekeying = rekey.is_some() && vault.needs_rekey();
                            up_to_date = change.is_none() && !rekeying && vault.up_to_date(&opened);
                            Cond::Matches(etag.clone())
                        }
                        Got::Missing if vault.may_create_remote() => Cond::Absent,
                        // Without `s3:ListBucket`, AWS answers a GET for a
                        // missing object with 403: try a create-only PUT.
                        Got::Forbidden if vault.may_create_remote() && !exists => {
                            forbidden = true;
                            Cond::Absent
                        }
                        Got::Missing => return Err(RemoteMissing.into()),
                        Got::Forbidden => return Err(http_error("GET", 403)),
                    };
                    rekeying = rekey.is_some() && vault.needs_rekey();
                    changed |= rekeying && vault.prepare_rekey();
                    let mut out = vault.clone();
                    if let Some(c) = change.as_mut() {
                        c(&mut out)?;
                    }
                    if let (true, Some((sync_key, at))) = (rekeying, rekey) {
                        out.apply_rekey(sync_key, *at)?;
                    }
                    (out, condition, false)
                }
            };
            // Both size checks before either copy is written.
            let body = if up_to_date {
                None
            } else {
                Some(remote_body(&outgoing)?)
            };
            if changed {
                vault.to_file()?.save(store.path())?;
                pulled = true;
            }
            match body {
                None => return Ok(Summary { pulled, pushed: false }),
                Some(body) => (body, condition, upgrading, rekeying, outgoing.shared_payload()),
            }
        };

        if !bucket.put(&object, &body, condition.as_ref())? {
            // Someone else wrote in between; merge their version too. After a
            // 403 that may be another device creating it just now: fetch
            // again, and only a second 403 is reported.
            exists |= forbidden;
            continue;
        }
        // Uploaded: now the change counts locally too. If this save is lost,
        // the next sync recovers the new key through this device's own wrap.
        store.modify_with_key(key, |v| {
            if upgrading {
                *v = v.upgraded().context("the prepared upgrade is gone")?;
            }
            if let Some(c) = change.as_mut() {
                c(v)?;
            }
            if let (true, Some((sync_key, at))) = (rekeying, rekey) {
                v.apply_rekey(sync_key, *at)?;
            }
            v.confirm_upload();
            v.mark_synced(&uploaded);
            Ok(())
        })?;
        return Ok(Summary { pulled, pushed: true });
    }
    bail!("sync gave up after {ATTEMPTS} attempts: the remote copy kept changing")
}

/// "Newer version" if `body` says so, read on its own (only the version
/// field), before the envelope of this version is parsed.
fn refuse_newer(body: &[u8]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Version {
        version: u32,
    }
    if let Ok(Version { version }) = serde_json::from_slice::<Version>(body)
        && version > riegel_core::REMOTE_VERSION
    {
        return Err(riegel_core::Error::Version(version).into());
    }
    Ok(())
}

/// The object to upload, refused if the bucket copy would be too large to
/// download again.
pub(crate) fn remote_body(vault: &Vault) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(&vault.to_remote()?)?;
    if body.len() as u64 > MAX_OBJECT_BYTES {
        return Err(riegel_core::Error::TooLarge.into());
    }
    Ok(body)
}

/// A device entry for a key pair made on this device.
pub(crate) fn new_device(name: &str, public: &[u8], added_by: Option<Uuid>) -> Device {
    Device::new(name, public, added_by)
}

/// This computer's name as the user sees it: on macOS the Computer Name
/// (Sharing settings, e.g. "Anna's MacBook Pro"), else `hostname -s`
/// (without `.local`), else "Computer". A host name that is only a
/// generated id (some Macs have a UUID) is not used.
pub fn default_device_name() -> String {
    let run = |cmd: &str, args: &[&str]| {
        std::process::Command::new(cmd)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| riegel_core::pairing::clean_name(s.trim().trim_end_matches(".local")))
    };
    let readable = |n: &String| n.parse::<Uuid>().is_err();
    #[cfg(target_os = "macos")]
    if let Some(name) = run("scutil", &["--get", "ComputerName"]).filter(readable) {
        return name;
    }
    run("hostname", &["-s"])
        .filter(readable)
        .unwrap_or_else(|| "Computer".into())
}

/// Checks that the bucket honours conditional writes and has no copy of
/// this vault yet, makes this device the vault's first device (epoch 1) and
/// uploads. Works without `s3:ListBucket` (a 403 for the missing object).
///
/// Fails before changing anything when sync is already set up, the probe
/// fails or a copy exists ([`AlreadySynced`]). A failure after the settings
/// were saved carries [`FirstSyncFailed`]; the next sync uploads then.
pub fn init(store: &VaultStore, vault: &mut Vault, config: SyncConfig, device_name: &str) -> Result<Summary> {
    config.validate()?;
    let _sync = SyncLock::take(store)?;
    if unlock(store, vault.key())?.sync_config().is_some() {
        bail!("sync is already set up — turn it off first to change it");
    }
    probe(&config)?;
    let bucket = Bucket::new(&config)?;
    if let Got::Object(..) = bucket.get(&config.object_key(vault.vault_id()))? {
        return Err(AlreadySynced.into());
    }
    let (secret, public) = kem::generate();
    let me = new_device(device_name, &public, None);
    let sync_key = new_key();
    store.modify(vault, |v| {
        v.set_sync_config(Some(config));
        v.begin_sync(me, &secret, &sync_key);
        Ok(())
    })?;
    let summary = run(store, vault.key(), &mut None, &mut || {}).context(FirstSyncFailed);
    *vault = unlock(store, vault.key())?;
    summary
}

/// `riegel sync rotate` and device removal: under the sync lock, accepts the
/// latest remote copy first (aborting if that fails), then uploads a new
/// epoch with a fresh sync key, wrapped only for the devices not in
/// `remove` (which are marked removed in the same write). Saved locally only
/// after the upload succeeded. Returns the new epoch.
pub fn rotate(store: &VaultStore, key: &VaultKey, remove: &[Uuid]) -> Result<u64> {
    let _sync = SyncLock::take(store)?;
    rotate_locked(store, key, remove)
}

fn rotate_locked(store: &VaultStore, key: &VaultKey, remove: &[Uuid]) -> Result<u64> {
    let sync_key = new_key();
    let at = now_ms();
    let mut apply = |v: &mut Vault| -> Result<()> { Ok(v.rotate_sync(v.epoch() + 1, &sync_key, remove, at)?) };
    let summary = run(store, key, &mut Some(&mut apply), &mut || {})?;
    debug_assert!(summary.pushed);
    Ok(unlock(store, key)?.epoch())
}

/// Removes a device: a rotation without it ([`rotate`]). Refuses the last
/// device; this device only with `this_device_ok`, and then turns sync off
/// locally afterwards. Returns the removed device. Devices it added keep
/// their access: see [`remove_devices`].
pub fn remove_device(store: &VaultStore, key: &VaultKey, id: Uuid, this_device_ok: bool) -> Result<Device> {
    let removed = remove_devices(store, key, &[id], false, this_device_ok)?;
    Ok(removed.into_iter().find(|d| d.id == id).expect("removed"))
}

/// Removes `ids` in one rotation and, with `with_added`, every device they
/// added (directly or in turn, see `Vault::added_through`), as found in the
/// latest copy at the time of the rotation. Without it, those keep their
/// access; UIs show them first (`added_through`) and ask. Returns the
/// devices removed.
pub fn remove_devices(
    store: &VaultStore,
    key: &VaultKey,
    ids: &[Uuid],
    with_added: bool,
    this_device_ok: bool,
) -> Result<Vec<Device>> {
    let _sync = SyncLock::take(store)?;
    let targets = |v: &Vault| -> Vec<Uuid> {
        let mut all: Vec<Uuid> = ids.to_vec();
        if with_added {
            for id in ids {
                all.extend(v.added_through(*id).iter().map(|d| d.id));
            }
        }
        all.sort();
        all.dedup();
        all
    };
    let check = |v: &Vault, all: &[Uuid]| -> Result<()> {
        for id in ids {
            v.devices()
                .iter()
                .find(|d| d.id == *id && !d.is_removed())
                .context("no such device (or it was removed already)")?;
        }
        if let Some(me) = v.device_id()
            && all.contains(&me)
            && !this_device_ok
        {
            bail!("that would remove this device; that needs --this-device (sync is then turned off here)");
        }
        if !v.devices().iter().any(|d| !d.is_removed() && !all.contains(&d.id)) {
            bail!("that would remove the vault's last device; turn sync off instead");
        }
        Ok(())
    };
    let vault = unlock(store, key)?;
    check(&vault, &targets(&vault))?;
    drop(vault);
    let sync_key = new_key();
    let at = now_ms();
    let mut removed = Vec::new();
    let mut apply = |v: &mut Vault| -> Result<()> {
        // Recomputed on the copy being uploaded: the latest one, after a retry too.
        let all = targets(v);
        check(v, &all)?;
        removed = v.devices().iter().filter(|d| all.contains(&d.id)).cloned().collect();
        Ok(v.rotate_sync(v.epoch() + 1, &sync_key, &all, at)?)
    };
    run(store, key, &mut Some(&mut apply), &mut || {})?;
    let vault = unlock(store, key)?;
    if vault.device_id().is_some_and(|me| removed.iter().any(|d| d.id == me)) {
        store.modify_with_key(key, |v| {
            v.leave_sync();
            Ok(())
        })?;
    }
    Ok(removed)
}

/// What removing a device will do, built from the latest verified copy, for
/// the confirmation: [`plan_removal`], then [`execute_removal`] with it.
#[derive(Debug, Clone)]
pub struct RemovalPlan {
    pub target: Device,
    /// Devices added through the target (a hint: see `Vault::added_through`).
    pub added: Vec<Device>,
    /// Every device that is not removed and is not the target or one of
    /// `added`: who keeps access in any case.
    pub remaining: Vec<Device>,
    /// The target is this device (sync is turned off here afterwards).
    pub this_device: bool,
}

/// The device list changed between [`plan_removal`] and
/// [`execute_removal`]; nothing was removed. Plan and confirm again.
#[derive(Debug)]
pub struct RemovalChanged;

impl std::fmt::Display for RemovalChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the device list changed meanwhile; nothing was removed — review the devices again")
    }
}

impl std::error::Error for RemovalChanged {}

fn removal_sets(v: &Vault, id: Uuid) -> Option<(Device, Vec<Device>, Vec<Device>)> {
    let target = v.devices().iter().find(|d| d.id == id && !d.is_removed())?.clone();
    let added: Vec<Device> = v.added_through(id).into_iter().cloned().collect();
    let remaining = v
        .devices()
        .iter()
        .filter(|d| !d.is_removed() && d.id != id && !added.iter().any(|a| a.id == d.id))
        .cloned()
        .collect();
    Some((target, added, remaining))
}

fn ids(devices: &[Device]) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = devices.iter().map(|d| d.id).collect();
    ids.sort();
    ids
}

/// Syncs (accepting the latest copy), then describes removing `id`.
pub fn plan_removal(store: &VaultStore, key: &VaultKey, id: Uuid) -> Result<RemovalPlan> {
    sync(store, key).context("sync first failed, so nothing can be removed now")?;
    let vault = unlock(store, key)?;
    // Chosen before that sync, which may have re-keyed it: the entry now.
    let id = vault.successor(id);
    let (target, added, remaining) = removal_sets(&vault, id).context("no such device (or it was removed already)")?;
    Ok(RemovalPlan {
        this_device: vault.device_id() == Some(id),
        target,
        added,
        remaining,
    })
}

/// Removes `plan.target` (and, with `with_added`, `plan.added`) in one
/// rotation, but only if the latest copy still gives the same sets as the
/// plan; otherwise [`RemovalChanged`] and nothing happens. Refuses to leave
/// no device, and this device without `this_device_ok`.
pub fn execute_removal(
    store: &VaultStore,
    key: &VaultKey,
    plan: &RemovalPlan,
    with_added: bool,
    this_device_ok: bool,
) -> Result<Vec<Device>> {
    let _sync = SyncLock::take(store)?;
    let mut remove = vec![plan.target.id];
    if with_added {
        remove.extend(plan.added.iter().map(|d| d.id));
    }
    let me = unlock(store, key)?.device_id();
    if me.is_some_and(|me| remove.contains(&me)) && !this_device_ok {
        bail!("that would remove this device; that needs --this-device (sync is then turned off here)");
    }
    let keeps_one = plan.remaining.len() + if with_added { 0 } else { plan.added.len() } > 0;
    if !keeps_one {
        bail!("that would remove the vault's last device; turn sync off instead");
    }
    let sync_key = new_key();
    let at = now_ms();
    let mut apply = |v: &mut Vault| -> Result<()> {
        let (_, added, remaining) = removal_sets(v, plan.target.id).ok_or(RemovalChanged)?;
        if ids(&added) != ids(&plan.added) || ids(&remaining) != ids(&plan.remaining) {
            return Err(RemovalChanged.into());
        }
        Ok(v.rotate_sync(v.epoch() + 1, &sync_key, &remove, at)?)
    };
    run(store, key, &mut Some(&mut apply), &mut || {})?;
    let vault = unlock(store, key)?;
    let removed: Vec<Device> = vault
        .devices()
        .iter()
        .filter(|d| remove.contains(&d.id))
        .cloned()
        .collect();
    if me.is_some_and(|me| remove.contains(&me)) {
        store.modify_with_key(key, |v| {
            v.leave_sync();
            Ok(())
        })?;
    }
    Ok(removed)
}

/// What [`repair`] would replace, for the confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairCase {
    /// No object at all.
    Missing,
    /// The bucket refuses to read it (403): missing without `s3:ListBucket`,
    /// or no permission. Repaired only create-only, so nothing is overwritten.
    Unreadable,
    /// Older than this device's epoch (or a version 2 copy).
    Rollback,
    /// Not a readable vault copy, or it failed verification.
    Damaged,
}

/// What [`repair`] would do, for the confirmation.
#[derive(Debug, Clone)]
pub struct RepairPlan {
    pub case: RepairCase,
    /// What the confirmation was for: create-only, or replacing exactly the
    /// object with this ETag. The repair does that or nothing.
    pub(crate) condition: Cond,
    /// Who gets the new key: the devices this device knows and has not seen
    /// removed. A device removed elsewhere that this device has not heard of
    /// yet is among them, and gets access again (see the protocol document, G5).
    pub devices: Vec<Device>,
}

/// Why the synced copy needs [`repair`] and who would get access, or an
/// error if it must not be repaired from here: it is fine, or this device
/// may have been removed (no wrap, or the copy says so), or it is a newer
/// format.
pub fn repair_check(store: &VaultStore, key: &VaultKey) -> Result<RepairPlan> {
    let _sync = SyncLock::take(store)?;
    let (case, condition, _) = repair_target(store, key)?;
    let devices = unlock(store, key)?
        .devices()
        .iter()
        .filter(|d| !d.is_removed())
        .cloned()
        .collect();
    Ok(RepairPlan {
        case,
        condition,
        devices,
    })
}

fn repair_target(store: &VaultStore, key: &VaultKey) -> Result<(RepairCase, Cond, u64)> {
    let vault = unlock(store, key)?;
    let config = vault.sync_config().context("sync is not set up")?.clone();
    if !matches!(vault.membership(), Membership::Member { .. }) {
        return Err(riegel_core::Error::from(Rejected::NeedsPairing).into());
    }
    let bucket = Bucket::new(&config)?;
    let object = config.object_key(vault.vault_id());
    let (body, etag) = match bucket.get(&object) {
        Ok(Got::Missing) => return Ok((RepairCase::Missing, Cond::Absent, 0)),
        // Without `s3:ListBucket` a missing object reads 403 too. A
        // create-only upload can't overwrite anything, so try that; a real
        // permission problem then fails on the PUT.
        Ok(Got::Forbidden) => return Ok((RepairCase::Unreadable, Cond::Absent, 0)),
        Ok(Got::Object(body, etag)) => (body, etag),
        // Too large to read: replace exactly what was seen (its own ETag), and
        // only if its first bytes show a format this version knows.
        Err(e) if e.is::<RemoteTooLarge>() => {
            let big = e.downcast_ref::<RemoteTooLarge>().expect("checked");
            match leading_version(&big.start) {
                Some(v) if v <= riegel_core::REMOTE_VERSION => {}
                Some(v) => return Err(riegel_core::Error::Version(v).into()),
                None => bail!(
                    "the oversized object in the bucket does not show which format it is, so it is not replaced; \
                     check the bucket"
                ),
            }
            return Ok((RepairCase::Damaged, Cond::Matches(big.etag.clone()), 0));
        }
        Err(e) => return Err(e),
    };
    // The format version first, on its own: a newer version's copy may not
    // fit this version's layout and is not "damaged".
    refuse_newer(&body)?;
    let file = match RemoteFile::parse(&body) {
        Ok(f) => f,
        Err(_) => return Ok((RepairCase::Damaged, Cond::Matches(etag), 0)),
    };
    let hint = file.epoch.min(MAX_REPAIR_EPOCH);
    match vault.open_remote(&file) {
        Ok(_) => bail!("the synced copy is fine; nothing to repair (a sync brings this device up to date)"),
        Err(riegel_core::Error::Remote(Rejected::Rollback { .. })) => {
            Ok((RepairCase::Rollback, Cond::Matches(etag), hint))
        }
        Err(riegel_core::Error::Remote(Rejected::Malformed | Rejected::Undecryptable | Rejected::Unverified)) => {
            Ok((RepairCase::Damaged, Cond::Matches(etag), hint))
        }
        Err(e) => Err(e.into()),
    }
}

/// The `"version": n` at the start of a JSON object, if it is its first
/// field (as every Riegel version writes it).
fn leading_version(start: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(start.get(..start.len().min(256))?)
        .ok()
        .or_else(|| {
            // Cut inside a character: the version comes long before.
            std::str::from_utf8(&start[..64.min(start.len())]).ok()
        })?;
    let rest = text
        .trim_start()
        .strip_prefix('{')?
        .trim_start()
        .strip_prefix("\"version\"")?;
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    // Only a complete number: one cut off where the read stopped ("3" of
    // "30") is unknown.
    match rest[end..].chars().next() {
        Some(',' | '}') => {}
        Some(c) if c.is_ascii_whitespace() => {}
        _ => return None,
    }
    rest[..end].parse().ok()
}

/// What a repair was confirmed for changed after the confirmation; nothing
/// was uploaded. Check and confirm again.
#[derive(Debug, PartialEq, Eq)]
pub enum RepairChanged {
    /// The devices that would get the new key.
    Devices,
    /// The synced copy itself: its state, or which object would be replaced.
    Copy,
}

impl std::fmt::Display for RepairChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Devices => {
                "the devices that would get the new key changed meanwhile; nothing was repaired — check again"
            }
            Self::Copy => "the synced copy changed since it was checked; nothing was repaired — check again",
        })
    }
}

impl std::error::Error for RepairChanged {}

/// Epochs above this in a damaged copy are not followed by a repair.
const MAX_REPAIR_EPOCH: u64 = 1 << 62;

/// `riegel sync repair`, after the user confirmed: replaces a missing,
/// rolled back or damaged synced copy with this device's vault as a new
/// epoch above both its own and the copy's claimed one, wrapped for the
/// devices this device knows (not removed). Refused in the "may have been
/// removed" state and when the copy is fine. Returns the new epoch.
pub fn repair(store: &VaultStore, key: &VaultKey, plan: &RepairPlan) -> Result<u64> {
    let _sync = SyncLock::take(store)?;
    let (case, condition, hint) = repair_target(store, key)?;
    // Only what was confirmed: a create-only repair stays create-only, a
    // replacement replaces the very object that was looked at.
    if case != plan.case || condition != plan.condition {
        return Err(RepairChanged::Copy.into());
    }
    let vault = unlock(store, key)?;
    // Only for exactly the devices the user confirmed.
    let mut now: Vec<Uuid> = vault
        .devices()
        .iter()
        .filter(|d| !d.is_removed())
        .map(|d| d.id)
        .collect();
    let mut confirmed: Vec<Uuid> = plan.devices.iter().map(|d| d.id).collect();
    now.sort();
    confirmed.sort();
    if now != confirmed {
        return Err(RepairChanged::Devices.into());
    }
    let config = vault.sync_config().context("sync is not set up")?.clone();
    let epoch = vault.epoch().max(hint) + 1;
    let sync_key = new_key();
    let at = now_ms();
    let mut out = vault.clone();
    out.rotate_sync(epoch, &sync_key, &[], at)?;
    // A4: devices that held this device's epoch merge the repaired copy.
    let replaced = vault.epoch();
    out.set_repaired_from(replaced);
    let body = remote_body(&out)?;
    // Exactly what goes up; edits made meanwhile stay pending.
    let uploaded = out.shared_payload();
    let bucket = Bucket::new(&config)?;
    if !bucket.put(&config.object_key(vault.vault_id()), &body, condition.as_ref())? {
        bail!("the synced copy changed meanwhile — run `riegel sync`, then repair again if still needed");
    }
    store.modify_with_key(key, |v| {
        v.rotate_sync(epoch, &sync_key, &[], at)?;
        v.set_repaired_from(replaced);
        v.mark_synced(&uploaded);
        v.confirm_upload();
        Ok(())
    })?;
    Ok(epoch)
}

/// Deletes this device's copy of the vault (the synced copy stays). Takes
/// the sync lock, then the vault lock, like every writer, so it waits for a
/// running sync or edit; writers that were waiting fail afterwards, since
/// each one loads the file first and it is gone.
///
/// The (empty) lock files stay: unlinking one while a writer waits on it
/// would let a newcomer create and lock a new file of the same name, so the
/// two would no longer exclude each other.
pub fn delete_local(store: &VaultStore) -> Result<()> {
    let _sync = SyncLock::take(store)?;
    let _lock = VaultFile::lock(store.path())?;
    match std::fs::remove_file(store.path()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// Checks with a throwaway object that the bucket rejects conditional writes
/// that should fail. Some S3-compatible stores ignore `If-Match` /
/// `If-None-Match`, which would make sync silently lose updates.
pub fn probe(config: &SyncConfig) -> Result<()> {
    let bucket = Bucket::new(config)?;
    let object = format!("{}riegel-probe-{}.tmp", config.prefix, Uuid::new_v4());
    let checks = || -> Result<()> {
        if !bucket.put(&object, b"first", Some(&Cond::Absent))? {
            bail!("could not create a test object");
        }
        if bucket.put(&object, b"second", Some(&Cond::Absent))? {
            return Err(ConditionalWritesIgnored(
                "the bucket ignores If-None-Match on PUT, so sync cannot be used with it",
            )
            .into());
        }
        if bucket.put(
            &object,
            b"third",
            Some(&Cond::Matches("\"00000000000000000000000000000000\"".into())),
        )? {
            return Err(
                ConditionalWritesIgnored("the bucket ignores If-Match on PUT, so sync cannot be used with it").into(),
            );
        }
        match bucket.get(&object)? {
            Got::Object(body, _) if body == b"first" => Ok(()),
            Got::Forbidden => Err(http_error("GET", 403).context(
                "reading the test object back was refused: the access key can write but not read (it needs \
                 s3:GetObject)",
            )),
            _ => Err(ConditionalWritesIgnored(
                "a rejected conditional write changed the test object, so sync cannot be used with this bucket",
            )
            .into()),
        }
    };
    let result = checks();
    let cleanup = bucket.delete(&object);
    result.context("checking the bucket for conditional writes")?;
    cleanup.context("deleting the test object")
}

pub(crate) fn unlock(store: &VaultStore, key: &VaultKey) -> Result<Vault> {
    Vault::unlock_with_key(&store.load()?, key.clone()).context("the local key no longer opens the local vault")
}

pub(crate) enum Got {
    Object(Vec<u8>, String),
    Missing,
    /// HTTP 403: no access, or (on AWS without `s3:ListBucket`) missing.
    Forbidden,
}

/// A conditional PUT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cond {
    /// `If-None-Match: *`
    Absent,
    /// `If-Match: <etag>`
    Matches(String),
}

impl Cond {
    fn as_ref(&self) -> Option<&Self> {
        Some(self)
    }
}

pub(crate) struct Bucket {
    bucket: rusty_s3::Bucket,
    credentials: Credentials,
    agent: ureq::Agent,
}

/// The HTTP client for `config`'s endpoint: no redirects, a timeout, an
/// environment proxy only for https.
pub(crate) fn agent(config: &SyncConfig) -> ureq::Agent {
    // Plain http is only allowed for loopback: never hand those requests
    // (signed URLs in clear text) to an `HTTP_PROXY` from the environment.
    // https goes through a proxy as an end-to-end TLS tunnel, so it may.
    let proxy = if endpoint_is_https(config) {
        ureq::Proxy::try_from_env()
    } else {
        None
    };
    ureq::Agent::config_builder()
        .proxy(proxy)
        .http_status_as_error(false)
        .timeout_global(Some(TIMEOUT))
        // Signed requests must not be followed elsewhere: a redirected
        // PUT turns into a GET that "succeeds". Any 3xx is an error.
        .max_redirects(0)
        .build()
        .into()
}

pub(crate) fn s3_bucket(config: &SyncConfig) -> Result<rusty_s3::Bucket> {
    let endpoint = config.endpoint.parse().context("invalid S3 endpoint URL")?;
    rusty_s3::Bucket::new(endpoint, UrlStyle::Path, config.bucket.clone(), config.region.clone())
        .context("invalid S3 endpoint or bucket name")
}

impl Bucket {
    pub(crate) fn new(config: &SyncConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            bucket: s3_bucket(config)?,
            // rusty-s3 keeps the secret in a `Zeroizing<String>`.
            credentials: Credentials::new(config.access_key_id.clone(), config.secret_access_key.clone()),
            agent: agent(config),
        })
    }

    /// Body and ETag, missing, or forbidden.
    pub(crate) fn get(&self, object: &str) -> Result<Got> {
        let url = self.bucket.get_object(Some(&self.credentials), object).sign(SIGNED_FOR);
        get_url(&self.agent, url.as_str())
    }

    /// `false` when the condition failed (HTTP 412, or 409): someone else wrote first.
    pub(crate) fn put(&self, object: &str, body: &[u8], condition: Option<&Cond>) -> Result<bool> {
        let header = condition.map(|c| match c {
            Cond::Absent => ("if-none-match", "*".to_string()),
            Cond::Matches(etag) => ("if-match", etag.clone()),
        });
        let mut action = self.bucket.put_object(Some(&self.credentials), object);
        if let Some((name, value)) = &header {
            action.headers_mut().insert(*name, value.clone());
        }
        let url = action.sign(SIGNED_FOR);
        put_url(
            &self.agent,
            url.as_str(),
            header.as_ref().map(|(n, v)| (*n, v.as_str())),
            body,
        )
    }

    pub(crate) fn delete(&self, object: &str) -> Result<()> {
        self.delete_within(object, TIMEOUT)
    }

    /// [`Bucket::delete`] that gives up after `timeout` (at most [`TIMEOUT`]).
    pub(crate) fn delete_within(&self, object: &str, timeout: Duration) -> Result<()> {
        let url = self
            .bucket
            .delete_object(Some(&self.credentials), object)
            .sign(SIGNED_FOR);
        let response = self
            .agent
            .delete(url.as_str())
            .config()
            .timeout_global(Some(timeout.min(TIMEOUT)))
            .build()
            .call()
            .map_err(|e| network("DELETE", e))?;
        match response.status().as_u16() {
            200..=299 | 404 => Ok(()),
            status => Err(http_error("DELETE", status)),
        }
    }
}

/// GET of a (pre-)signed URL.
pub(crate) fn get_url(agent: &ureq::Agent, url: &str) -> Result<Got> {
    let mut response = agent.get(url).call().map_err(|e| network("GET", e))?;
    match response.status().as_u16() {
        200 => {
            let etag = etag(&response).context("S3 GET response has no ETag")?;
            // Read one byte past the limit ourselves: an oversized object is
            // reported with its ETag and first bytes instead of a read error.
            use std::io::Read;
            let mut body = Vec::new();
            response
                .body_mut()
                .with_config()
                .limit(MAX_OBJECT_BYTES + 1)
                .reader()
                .take(MAX_OBJECT_BYTES + 1)
                .read_to_end(&mut body)
                .map_err(|e| network("GET", ureq::Error::Io(e)))?;
            if body.len() as u64 > MAX_OBJECT_BYTES {
                body.truncate(4096);
                return Err(RemoteTooLarge { etag, start: body }.into());
            }
            Ok(Got::Object(body, etag))
        }
        404 => Ok(Got::Missing),
        403 => Ok(Got::Forbidden),
        status => Err(http_error("GET", status)),
    }
}

/// PUT to a (pre-)signed URL with the header that was signed with it.
/// `false` when its condition failed (HTTP 412, or 409).
pub(crate) fn put_url(agent: &ureq::Agent, url: &str, header: Option<(&str, &str)>, body: &[u8]) -> Result<bool> {
    let mut request = agent.put(url);
    if let Some((name, value)) = header {
        request = request.header(name, value);
    }
    let response = request.send(body).map_err(|e| network("PUT", e))?;
    match response.status().as_u16() {
        200..=299 => Ok(true),
        // 409: AWS's answer to a truly concurrent conditional write.
        412 | 409 => Ok(false),
        status => Err(http_error("PUT", status)),
    }
}

/// `validate` already allowed only `https` or loopback `http`.
fn endpoint_is_https(config: &SyncConfig) -> bool {
    config
        .endpoint
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

fn etag(response: &ureq::http::Response<ureq::Body>) -> Option<String> {
    response.headers().get("etag")?.to_str().ok().map(str::to_owned)
}

// Neither message includes the request URL: it carries the signature.
fn network(method: &'static str, e: ureq::Error) -> anyhow::Error {
    match e {
        ureq::Error::BadUri(_) | ureq::Error::RequireHttpsOnly(_) => {
            anyhow!("S3 {method} failed: invalid URL")
        }
        e => Unreachable {
            method,
            message: e.to_string(),
        }
        .into(),
    }
}

pub(crate) fn http_error(method: &'static str, status: u16) -> anyhow::Error {
    HttpStatus { method, status }.into()
}

/// The S3 server could not be reached or did not answer (offline, DNS,
/// refused, timeout, TLS).
#[derive(Debug)]
pub struct Unreachable {
    method: &'static str,
    message: String,
}

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S3 {} failed: {}", self.method, self.message)
    }
}

impl std::error::Error for Unreachable {}

/// The S3 server answered with an unexpected HTTP status.
#[derive(Debug)]
pub struct HttpStatus {
    method: &'static str,
    pub status: u16,
}

impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hint = match (self.method, self.status) {
            ("GET", 403) => {
                " (check the access key, secret and region; on AWS a missing object also gives 403 \
                 without the s3:ListBucket permission)"
            }
            (_, 403) => " (check the access key, secret and region)",
            (_, 404) => " (does the bucket exist?)",
            (_, 300..=399) => " (redirects are not followed; check the endpoint URL and region)",
            _ => "",
        };
        write!(f, "S3 {} returned HTTP {}{hint}", self.method, self.status)
    }
}

impl std::error::Error for HttpStatus {}

/// [`probe`] found that the bucket ignores conditional writes.
#[derive(Debug)]
pub struct ConditionalWritesIgnored(&'static str);

impl std::fmt::Display for ConditionalWritesIgnored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ConditionalWritesIgnored {}

/// Why a sync, `init` or probe failed, for apps that explain it in plain
/// words instead of showing the error chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// No wrap for this device in a newer copy: removed on another device,
    /// or the copy is damaged. Neutral; the local vault stays usable.
    CannotOpen,
    /// The (verified) device list says this device was removed.
    Removed,
    /// The vault was upgraded to per-device keys on another device: this
    /// device must be paired again.
    NeedsPairing,
    /// The synced copy is older than this device's: rolled back.
    Rollback,
    /// The synced copy is unreadable or failed verification; nothing was changed.
    RemoteDamaged,
    /// The synced copy is gone; nothing was uploaded.
    RemoteMissing,
    /// The object in the bucket is over the size limit; nothing was changed.
    RemoteTooLarge,
    /// `sync init`: a copy of this vault is in the bucket already.
    AlreadySynced,
    /// The synced copy was written by a newer Riegel.
    NewerVersion,
    /// HTTP 403: wrong access key, secret or region, or missing permissions.
    AccessDenied,
    /// HTTP 404 on a write: no such bucket.
    NoSuchBucket,
    /// The bucket ignores `If-Match` / `If-None-Match`.
    NoConditionalWrites,
    /// Plain `http` to a host other than localhost, or another invalid setting.
    InvalidSettings,
    /// A redirect: the endpoint or region is wrong.
    WrongEndpoint,
    /// Offline, unknown host, refused, timed out, TLS failure.
    Unreachable,
    /// Anything else (see the error chain).
    Other,
}

impl Problem {
    pub fn of(e: &anyhow::Error) -> Self {
        let has = |f: &dyn Fn(&(dyn std::error::Error + 'static)) -> bool| e.chain().any(f);
        if let Some(r) = e.chain().find_map(|c| match c.downcast_ref::<riegel_core::Error>() {
            Some(riegel_core::Error::Remote(r)) => Some(*r),
            _ => c.downcast_ref::<Rejected>().copied(),
        }) {
            return match r {
                Rejected::NoWrap => Self::CannotOpen,
                Rejected::Removed => Self::Removed,
                Rejected::NeedsPairing => Self::NeedsPairing,
                Rejected::Rollback { .. } => Self::Rollback,
                Rejected::Malformed | Rejected::Undecryptable | Rejected::Unverified => Self::RemoteDamaged,
            };
        }
        if has(&|c| c.is::<RemoteMissing>()) {
            return Self::RemoteMissing;
        }
        if has(&|c| c.is::<RemoteTooLarge>()) {
            return Self::RemoteTooLarge;
        }
        if has(&|c| c.is::<AlreadySynced>()) {
            return Self::AlreadySynced;
        }
        if has(&|c| c.is::<ConditionalWritesIgnored>()) {
            return Self::NoConditionalWrites;
        }
        if has(&|c| c.is::<Unreachable>()) {
            return Self::Unreachable;
        }
        if let Some(h) = e.chain().find_map(|c| c.downcast_ref::<HttpStatus>()) {
            return match h.status {
                403 => Self::AccessDenied,
                404 => Self::NoSuchBucket,
                300..=399 => Self::WrongEndpoint,
                _ => Self::Other,
            };
        }
        match e.chain().find_map(|c| c.downcast_ref::<riegel_core::Error>()) {
            Some(riegel_core::Error::Version(_)) => Self::NewerVersion,
            Some(riegel_core::Error::SyncConfig(_)) => Self::InvalidSettings,
            _ => Self::Other,
        }
    }

    /// One plain sentence for the user.
    pub fn summary(self) -> &'static str {
        match self {
            Self::CannotOpen => {
                "Can't open the synced copy: this device may have been removed from the vault, or the copy is \
                 damaged. Nothing was uploaded; this vault stays usable here."
            }
            Self::Removed => {
                "This device was removed from the vault on another device. Nothing was uploaded; this vault stays \
                 usable here."
            }
            Self::NeedsPairing => {
                "This vault now uses per-device keys: pair this device again. Your entries here are kept."
            }
            Self::Rollback => {
                "The synced copy is older than this device's (it was rolled back). Nothing was changed or uploaded; \
                 keep this vault."
            }
            Self::RemoteDamaged => {
                "The synced copy in the bucket is damaged. Nothing was changed or uploaded; keep this vault."
            }
            Self::RemoteMissing => "The synced copy is missing from the bucket. Nothing was uploaded; keep this vault.",
            Self::RemoteTooLarge => {
                "The object in the bucket is too large to be a vault copy. Nothing was changed or uploaded; keep this \
                 vault."
            }
            Self::AlreadySynced => {
                "This vault already has a synced copy in this bucket. Pair this device from one of its devices instead."
            }
            Self::NewerVersion => "The synced copy was written by a newer version of Riegel. Update Riegel here.",
            Self::AccessDenied => {
                "The bucket refused the access key. Check the access key ID, the secret and the region."
            }
            Self::NoSuchBucket => "The bucket doesn't exist. Check the bucket name and the endpoint.",
            Self::NoConditionalWrites => "This bucket doesn't support conditional writes, so sync can't use it safely.",
            Self::InvalidSettings => "The sync settings are invalid.",
            Self::WrongEndpoint => "The server redirected the request. Check the endpoint URL and the region.",
            Self::Unreachable => "Can't reach the server. Are you offline?",
            Self::Other => "Sync failed.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Device;
    use crate::testing::*;
    use riegel_core::{EntryInput, MatchMode, Payload};
    use std::sync::{Arc, Mutex, mpsc};

    fn remote(config: &SyncConfig, d: &Device) -> Option<(Vec<u8>, String)> {
        remote_object(config, d.vault().vault_id())
    }

    fn problem(e: &anyhow::Error) -> Problem {
        Problem::of(e)
    }

    #[test]
    fn concurrent_edits_converge() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        assert_eq!(b.names(), ["base"]);
        a.add("from a");
        b.add("from b");
        let base = a.vault().entries()[0].id;
        b.store
            .modify(&mut b.vault(), |v| Ok(v.set_match_mode(base, MatchMode::Exact)?))
            .unwrap();
        assert_eq!(
            a.sync().unwrap(),
            Summary {
                pulled: false,
                pushed: true
            }
        );
        assert_eq!(
            b.sync().unwrap(),
            Summary {
                pulled: true,
                pushed: true
            }
        );
        assert_eq!(
            a.sync().unwrap(),
            Summary {
                pulled: true,
                pushed: false
            }
        );
        assert_eq!(a.names(), ["base", "from a", "from b"]);
        assert_eq!(a.names(), b.names());
        assert_eq!(a.vault().get(base).unwrap().match_mode, MatchMode::Exact);
        assert_eq!(a.vault().devices().len(), 2);
    }

    #[test]
    fn deletes_do_not_come_back_from_a_stale_copy() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let stale = b.bytes();
        let base = a.vault().entries()[0].id;
        a.store.modify(&mut a.vault(), |v| Ok(v.remove(base)?)).unwrap();
        a.sync().unwrap();
        assert!(b.sync().unwrap().pulled);
        assert!(b.names().is_empty());
        // B goes back to its old file (e.g. restored from a backup) and syncs.
        std::fs::write(b.store.path(), stale).unwrap();
        assert_eq!(b.names(), ["base"]);
        b.sync().unwrap();
        assert!(b.names().is_empty());
        a.sync().unwrap();
        assert!(a.names().is_empty());
    }

    #[test]
    fn lost_race_is_retried_and_converges() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        a.add("from a");
        b.add("from b");
        let mut calls = 0;
        let _lock = SyncLock::take(&b.store).unwrap();
        // A pushes right after B's GET, so B's first PUT gets a 412.
        let summary = run(&b.store, &b.key(), &mut None, &mut || {
            calls += 1;
            if calls == 1 {
                a.sync().unwrap();
            }
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(
            summary,
            Summary {
                pulled: true,
                pushed: true
            }
        );
        a.sync().unwrap();
        assert_eq!(a.names(), ["base", "from a", "from b"]);
        assert_eq!(a.names(), b.names());
    }

    #[test]
    fn removed_device_is_cut_off_and_the_others_continue() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let c = pair(&a, "Laptop");
        let (b_id, c_id) = (b.device_id(), c.device_id());
        c.add("from c, during the removal");
        // C syncs right after A's GET: A's rotation PUT fails once and is
        // redone on top of C's edit.
        let mut calls = 0;
        let key = a.key();
        let sync_key = new_key();
        {
            let _lock = SyncLock::take(&a.store).unwrap();
            let mut apply = |v: &mut Vault| -> Result<()> { Ok(v.rotate_sync(v.epoch() + 1, &sync_key, &[b_id], 1)?) };
            run(&a.store, &key, &mut Some(&mut apply), &mut || {
                calls += 1;
                if calls == 1 {
                    c.sync().unwrap();
                }
            })
            .unwrap();
        }
        assert_eq!(calls, 2);
        assert_eq!(a.epoch(), 2);
        assert!(a.names().contains(&"from c, during the removal".to_string()));
        a.add("after the removal");
        a.sync().unwrap();

        // B can't open anything written since, and uploads nothing.
        let before = remote(&config, &a).unwrap();
        let b_before = b.bytes();
        b.add("from the removed phone");
        let b_after_edit = b.bytes();
        let err = b.sync().unwrap_err();
        assert_eq!(problem(&err), Problem::CannotOpen, "{err:#}");
        assert!(format!("{err:#}").contains("may have been removed"), "{err:#}");
        assert_eq!(remote(&config, &a).unwrap(), before);
        assert_ne!(b_before, b_after_edit);
        assert_eq!(b.bytes(), b_after_edit, "local vault untouched");
        assert_eq!(b.epoch(), 1);
        let (body, _) = before;
        assert!(b.vault().open_remote(&RemoteFile::parse(&body).unwrap()).is_err());

        // C continues without any action.
        assert!(c.sync().unwrap().pulled);
        assert_eq!(c.epoch(), 2);
        assert!(c.names().contains(&"after the removal".to_string()));
        let devices = c.vault().devices().to_vec();
        assert!(devices.iter().find(|d| d.id == b_id).unwrap().is_removed());
        assert!(!devices.iter().find(|d| d.id == c_id).unwrap().is_removed());
    }

    #[test]
    fn remove_device_refuses_the_last_and_needs_a_flag_for_itself() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let me = a.device_id();
        let err = remove_device(&a.store, &a.key(), me, true).unwrap_err();
        assert!(format!("{err:#}").contains("last device"), "{err:#}");
        let b = pair(&a, "Phone");
        let err = remove_device(&a.store, &a.key(), me, false).unwrap_err();
        assert!(format!("{err:#}").contains("--this-device"), "{err:#}");
        // Nor through the devices it added.
        let err = remove_devices(&b.store, &b.key(), &[me], true, false).unwrap_err();
        assert!(format!("{err:#}").contains("--this-device"), "{err:#}");
        assert_eq!(a.epoch(), 1);
        remove_device(&a.store, &a.key(), me, true).unwrap();
        assert_eq!(a.vault().membership(), Membership::Off);
        assert!(b.sync().unwrap().pulled);
        assert_eq!(b.epoch(), 2);
        assert!(b.vault().devices().iter().find(|d| d.id == me).unwrap().is_removed());
    }

    /// A removed device R with the S3 key, every public key and every sync
    /// key up to its removal writes what it likes into the bucket.
    #[test]
    fn a_removed_device_with_the_bucket_key_cannot_get_anything_accepted() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let c = pair(&a, "Laptop");
        let r = pair(&a, "Lost phone");
        let r_id = r.device_id();
        let removed_state = r.vault();
        remove_device(&a.store, &a.key(), r_id, false).unwrap();
        c.sync().unwrap();
        let vault_id = a.vault().vault_id();

        let forged = |proofs: bool, epoch: u64| {
            let mut evil = removed_state.clone();
            let mut input = EntryInput::default();
            input.name = "injected".into();
            evil.add(input);
            if epoch > evil.epoch() {
                evil.rotate_sync(epoch, &new_key(), &[], 1).unwrap();
            }
            let mut file = evil.to_remote().unwrap();
            if !proofs {
                file.proofs.clear();
            }
            serde_json::to_vec(&file).unwrap()
        };
        let attacks = [
            ("new key, with the proofs it can make", forged(true, 50)),
            ("new key, no proofs", forged(false, 50)),
            ("entries under the last key it knew", forged(true, 0)),
        ];
        for (what, body) in attacks {
            put_raw(&config, vault_id, &body);
            for victim in [&a, &c] {
                let (bytes, epoch) = (victim.bytes(), victim.epoch());
                let err = victim.sync().unwrap_err();
                assert!(
                    matches!(problem(&err), Problem::RemoteDamaged | Problem::Rollback),
                    "{what}: {err:#}"
                );
                assert_eq!(victim.bytes(), bytes, "{what}: local state changed");
                assert_eq!(victim.epoch(), epoch);
                assert_eq!(
                    remote_object(&config, vault_id).unwrap().0,
                    body,
                    "{what}: something was uploaded"
                );
                assert!(!victim.names().contains(&"injected".to_string()));
            }
        }
        // Its device list re-adding itself is in those copies too; a removal
        // stays even in a merge.
        assert!(a.vault().devices().iter().find(|d| d.id == r_id).unwrap().is_removed());
    }

    /// The removed device forges a copy at the epoch before its removal that
    /// adds a device of its own, or removes an honest one; a stale device
    /// takes it (G5), then the real next epoch. The forged membership must
    /// not reach that epoch.
    #[test]
    fn forged_membership_does_not_survive_into_the_next_epoch() {
        let Some(config) = s3() else { return };
        for variant in ["add", "remove"] {
            let (a, _cleanup) = founder(&config);
            let stale = pair(&a, "Stale tablet");
            let d = pair(&a, "Honest laptop");
            let r = pair(&a, "Lost phone");
            stale.sync().unwrap();
            let (r_id, d_id) = (r.device_id(), d.device_id());
            let removed_state = r.vault();
            remove_device(&a.store, &a.key(), r_id, false).unwrap();
            let vault_id = a.vault().vault_id();
            let (honest, _) = remote(&config, &a).unwrap();

            let mut forged = removed_state.clone();
            let (_, public) = kem::generate();
            let x = new_device("X", &public, None);
            let x_id = x.id;
            match variant {
                "add" => forged.add_device(x),
                _ => {
                    // Marked removed through a merge of a copy saying so.
                    let mut evil = forged.shared_payload();
                    let mut json = serde_json::to_value(&evil).unwrap();
                    for dv in json["devices"].as_array_mut().unwrap() {
                        if dv["id"] == serde_json::json!(d_id) {
                            dv["removed_at"] = 1.into();
                        }
                    }
                    evil = serde_json::from_value(json).unwrap();
                    forged.merge(&evil).unwrap();
                }
            }
            put_raw(
                &config,
                vault_id,
                &serde_json::to_vec(&forged.to_remote().unwrap()).unwrap(),
            );
            stale.sync().unwrap(); // G5: accepted
            put_raw(&config, vault_id, &honest);
            if variant == "remove" {
                // The forged removal is permanent there: the real copy is
                // refused, nothing uploaded; the stale device must re-pair.
                assert_eq!(problem(&stale.sync().unwrap_err()), Problem::RemoteDamaged);
                assert_eq!(remote(&config, &a).unwrap().0, honest);
                a.sync().unwrap();
                d.sync().unwrap();
                continue;
            }
            stale.sync().unwrap();
            let (body, _) = remote(&config, &a).unwrap();
            let file = RemoteFile::parse(&body).unwrap();
            assert_eq!(file.epoch, 2, "{variant}");
            assert!(!file.wraps.contains_key(&x_id), "{variant}: X got a wrap");
            assert!(file.wraps.contains_key(&d_id), "{variant}: D lost its wrap");
            assert!(!file.wraps.contains_key(&r_id), "{variant}: R got a wrap");
            a.sync().unwrap();
            d.sync().unwrap();
            for v in [&a, &d, &stale] {
                let devices = v.vault().devices().to_vec();
                assert!(devices.iter().all(|dv| dv.id != x_id), "{variant}");
                assert!(
                    !devices.iter().find(|dv| dv.id == d_id).unwrap().is_removed(),
                    "{variant}"
                );
            }
        }
    }

    #[test]
    fn a_hostile_bucket_causes_only_visible_harmless_failures() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let vault_id = a.vault().vault_id();
        let (old, _) = remote(&config, &a).unwrap();
        rotate(&a.store, &a.key(), &[]).unwrap();
        b.sync().unwrap();
        let (good, _) = remote(&config, &a).unwrap();
        let good_file: serde_json::Value = serde_json::from_slice(&good).unwrap();
        let with = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good_file.clone();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        // A copy one epoch ahead of both devices, as a third device could make it.
        let mut ahead = a.vault();
        ahead.rotate_sync(ahead.epoch() + 1, &new_key(), &[], 1).unwrap();
        let ahead: serde_json::Value = serde_json::to_value(ahead.to_remote().unwrap()).unwrap();
        let ahead_with = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = ahead.clone();
            f(&mut v);
            serde_json::to_vec(&v).unwrap()
        };
        let cases: Vec<(&str, Option<Vec<u8>>, Problem)> = vec![
            ("rollback", Some(old), Problem::Rollback),
            (
                "huge epoch",
                Some(with(&|v| v["epoch"] = (1u64 << 60).into())),
                Problem::CannotOpen,
            ),
            (
                "missing wraps",
                Some(ahead_with(&|v| v["wraps"] = serde_json::json!({}))),
                Problem::CannotOpen,
            ),
            (
                "missing proofs",
                Some(ahead_with(&|v| v["proofs"] = serde_json::json!({}))),
                Problem::RemoteDamaged,
            ),
            (
                "truncated data",
                Some(with(&|v| v["data"] = "AAAA".into())),
                Problem::RemoteDamaged,
            ),
            ("not json", Some(b"<html>".to_vec()), Problem::RemoteDamaged),
            ("deleted", None, Problem::RemoteMissing),
        ];
        for (what, body, expected) in cases {
            match &body {
                Some(body) => put_raw(&config, vault_id, body),
                None => delete_raw(&config, vault_id),
            }
            for d in [&a, &b] {
                let (bytes, epoch) = (d.bytes(), d.epoch());
                d.add("local edit");
                let edited = d.bytes();
                let err = d.sync().unwrap_err();
                assert_eq!(problem(&err), expected, "{what}: {err:#}");
                assert_eq!(d.bytes(), edited, "{what}: local vault changed");
                assert_ne!(bytes, edited);
                assert_eq!(d.epoch(), epoch, "{what}: high-water mark moved");
                assert_eq!(remote(&config, d).map(|r| r.0), body, "{what}: uploaded");
            }
        }
        // With the real copy back everything works again.
        put_raw(&config, vault_id, &good);
        a.sync().unwrap();
        b.sync().unwrap();
        a.sync().unwrap();
        assert_eq!(a.names(), b.names());
    }

    #[test]
    fn a_device_offline_across_three_rotations_catches_up() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Offline phone");
        rotate(&a.store, &a.key(), &[]).unwrap();
        let d = pair(&a, "New laptop");
        rotate(&d.store, &d.key(), &[]).unwrap();
        d.add("from d");
        d.sync().unwrap();
        rotate(&a.store, &a.key(), &[]).unwrap();
        assert_eq!(a.epoch(), 4);
        assert_eq!(b.epoch(), 1);
        assert!(b.sync().unwrap().pulled);
        assert_eq!(b.epoch(), 4);
        assert_eq!(b.names(), ["base", "from d"]);
    }

    #[test]
    fn a_rotation_whose_upload_fails_changes_nothing() {
        // GET serves the real copy, the PUT fails.
        let d = Device::new();
        let mut vault = d.create();
        vault.set_sync_config(Some(config_for("http://127.0.0.1:1".into())));
        let (secret, public) = kem::generate();
        vault.begin_sync(new_device("Mac", &public, None), &secret, &new_key());
        vault.confirm_upload();
        let body = serde_json::to_vec(&vault.to_remote().unwrap()).unwrap();
        let (url, seen) = fake_s3_with(move |m| match m {
            "GET" => ("200 OK", body.clone()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        vault.set_sync_config(Some(config_for(url)));
        d.store
            .modify_with_key(vault.key(), |v| {
                *v = vault.clone();
                Ok(())
            })
            .unwrap();
        let before = d.bytes();
        assert!(rotate(&d.store, &d.key(), &[]).is_err());
        assert_eq!(d.bytes(), before);
        assert_eq!(d.epoch(), 1);
        assert_eq!(*seen.lock().unwrap(), ["GET", "PUT"]);
    }

    #[test]
    fn a_rotation_whose_local_save_is_lost_is_recovered_by_the_next_sync() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let before = a.bytes();
        rotate(&a.store, &a.key(), &[]).unwrap();
        // The upload went through, the save did not.
        std::fs::write(a.store.path(), before).unwrap();
        assert_eq!(a.epoch(), 1);
        assert!(a.sync().is_ok());
        assert_eq!(a.epoch(), 2);
    }

    #[test]
    fn a_newer_remote_format_is_reported_as_such_and_not_overwritten() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let (body, _) = remote(&config, &a).unwrap();
        let mut file: serde_json::Value = serde_json::from_slice(&body).unwrap();
        file["version"] = 5.into();
        let newer = serde_json::to_vec(&file).unwrap();
        put_raw(&config, a.vault().vault_id(), &newer);
        a.add("local");
        let err = a.sync().unwrap_err();
        assert_eq!(problem(&err), Problem::NewerVersion, "{err:#}");
        assert_eq!(remote(&config, &a).unwrap().0, newer);
    }

    #[test]
    fn otp_and_unknown_fields_travel() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let id = a.vault().entries()[0].id;
        a.store
            .modify(&mut a.vault(), |v| Ok(v.set_otp(id, Some("JBSWY3DPEHPK3PXP".into()))?))
            .unwrap();
        // A newer build's field on the entry, merged in on A.
        let vault = a.vault();
        let opened = vault.open_remote(&vault.to_remote().unwrap()).unwrap();
        let mut json = serde_json::to_value(opened.payload()).unwrap();
        let op = riegel_core::log::Op::write(
            vault.vault_id(),
            riegel_core::log::Body {
                device: uuid::Uuid::new_v4(),
                time: 1,
                entry: id,
                fields: [(
                    "attachment".to_owned(),
                    riegel_core::log::FieldValue {
                        rev: 1,
                        value: serde_json::json!({"name": "example.txt"}),
                    },
                )]
                .into(),
            },
        )
        .unwrap();
        json["ops"].as_array_mut().unwrap().push(op.text.0.clone().into());
        let newer: Payload = serde_json::from_value(json).unwrap();
        a.store.modify(&mut a.vault(), |v| Ok(v.merge(&newer)?)).unwrap();
        a.sync().unwrap();
        assert!(b.sync().unwrap().pulled);
        let e = b.vault().get(id).unwrap().clone();
        assert_eq!(e.otp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(e.unknown.0.contains_key("attachment"));
    }

    #[test]
    fn sync_turned_off_meanwhile_uploads_nothing() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        a.add("local only");
        let before = remote(&config, &a).unwrap();
        let key = a.key();
        let _lock = SyncLock::take(&a.store).unwrap();
        let summary = run(&a.store, &key, &mut None, &mut || {
            a.store
                .modify_with_key(&key, |v| {
                    v.leave_sync();
                    Ok(())
                })
                .unwrap();
        })
        .unwrap();
        assert_eq!(
            summary,
            Summary {
                pulled: false,
                pushed: false
            }
        );
        assert_eq!(remote_object(&config, a.vault().vault_id()).unwrap(), before);
    }

    #[test]
    fn merge_past_the_size_limit_leaves_both_copies_intact() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let big = "x".repeat(7 * 1024 * 1024);
        a.add_with_notes("big on a", &big);
        a.sync().unwrap();
        b.add_with_notes("big on b", &big);
        let before = remote(&config, &a).unwrap();
        let local = b.bytes();
        let err = b.sync().unwrap_err();
        assert!(format!("{err:#}").contains("16 MiB"), "{err:#}");
        assert_eq!(remote(&config, &a).unwrap(), before);
        assert_eq!(b.bytes(), local);
    }

    #[test]
    fn init_refuses_a_bucket_that_already_has_this_vault() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let mut vault = a.vault();
        disable(&a.store, &mut vault).unwrap();
        assert_eq!(a.vault().membership(), Membership::Off);
        assert!(a.vault().devices().is_empty());
        let err = init(&a.store, &mut vault, config, "Mac").unwrap_err();
        assert_eq!(problem(&err), Problem::AlreadySynced, "{err:#}");
        assert!(a.vault().sync_config().is_none());
    }

    #[test]
    fn two_vaults_in_one_bucket_stay_separate() {
        let Some(config) = s3() else { return };
        let (personal, _c1) = founder(&config);
        let (business, _c2) = founder(&config);
        personal.add("personal bank");
        business.add("work wiki");
        personal.sync().unwrap();
        business.sync().unwrap();
        assert_eq!(personal.names(), ["base", "personal bank"]);
        assert_eq!(business.names(), ["base", "work wiki"]);
        // One vault's local key with the other's file: refused before any upload.
        let err = sync(&business.store, &personal.key()).unwrap_err();
        assert!(format!("{err:#}").contains("no longer opens"), "{err:#}");
    }

    /// H2 / A1–A2: a stale device that accepted a removed device's forged
    /// copy drops the forged ops when it accepts the real new epoch (they are
    /// set aside), keeps its own edits (re-issued) and uploads them.
    #[test]
    fn a_stale_device_drops_forged_ops_when_it_accepts_the_new_epoch() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let s = pair(&a, "Stale");
        let r = pair(&a, "Lost phone");
        let vault_id = a.vault().vault_id();
        let removed_state = r.vault();
        remove_device(&a.store, &a.key(), r.device_id(), false).unwrap();
        let real = remote_object(&config, vault_id).unwrap().0;
        // R forges a copy under the last key it knew; S has not seen the removal.
        let mut evil = removed_state.clone();
        let mut input = EntryInput::default();
        input.name = "injected".into();
        evil.add(input);
        put_raw(
            &config,
            vault_id,
            &serde_json::to_vec(&evil.to_remote().unwrap()).unwrap(),
        );
        s.sync().unwrap();
        assert!(
            s.names().contains(&"injected".to_owned()),
            "a stale device is deceived (G5)"
        );
        s.add("mine, offline");
        // The real copy comes back; S accepts its epoch.
        put_raw(&config, vault_id, &real);
        s.sync().unwrap();
        assert!(!s.names().contains(&"injected".to_owned()));
        assert!(s.names().contains(&"mine, offline".to_owned()));
        let v = s.vault();
        assert!(!v.set_aside().is_empty(), "set aside, not destroyed (H6)");
        assert!(v.notices().iter().any(|n| n.text.contains("set aside")));
        a.sync().unwrap();
        assert!(a.names().contains(&"mine, offline".to_owned()));
        assert!(!a.names().contains(&"injected".to_owned()));
    }

    /// H4 / M3: the bucket hands back an older copy at the same epoch; a
    /// device that had synced the newer ops restores and reports them.
    #[test]
    fn a_rolled_back_copy_at_the_same_epoch_is_healed_by_the_next_sync() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let vault_id = a.vault().vault_id();
        let old = remote_object(&config, vault_id).unwrap().0;
        a.add("newer");
        a.sync().unwrap();
        b.sync().unwrap();
        put_raw(&config, vault_id, &old);
        b.sync().unwrap();
        assert!(
            b.vault()
                .notices()
                .iter()
                .any(|n| n.text.contains("missing 1 change; restored"))
        );
        let c = pair(&a, "Laptop");
        assert!(c.names().contains(&"newer".to_owned()), "uploaded again");
    }

    /// A4: a repair from a device that never saw another device's entry
    /// keeps it, because a device at the replaced epoch merges by union.
    #[test]
    fn a_repair_keeps_the_ops_of_devices_at_the_replaced_epoch() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let c = pair(&a, "Laptop");
        a.sync().unwrap();
        c.add("from c");
        c.sync().unwrap();
        b.sync().unwrap();
        put_raw(&config, a.vault().vault_id(), b"garbage");
        let plan = repair_check(&a.store, &a.key()).unwrap();
        repair(&a.store, &a.key(), &plan).unwrap();
        b.sync().unwrap();
        assert!(b.names().contains(&"from c".to_owned()));
        assert!(b.vault().set_aside().is_empty());
        a.sync().unwrap();
        assert!(a.names().contains(&"from c".to_owned()));
    }

    /// Migration: a build that only knows format 3 uploads only on top of the
    /// copy it accepted (conditional write), so it cannot overwrite format 4.
    #[test]
    fn an_old_build_cannot_overwrite_a_version_4_copy() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let vault_id = a.vault().vault_id();
        let (_, before) = remote_object(&config, vault_id).unwrap();
        a.add("upgraded");
        a.sync().unwrap();
        let (now, _) = remote_object(&config, vault_id).unwrap();
        let object = config.object_key(vault_id);
        assert!(!put_if(&config, &object, b"{\"version\":3}", Cond::Matches(before)));
        assert_eq!(remote_object(&config, vault_id).unwrap().0, now);
        let file = RemoteFile::parse(&now).unwrap();
        assert_eq!(file.version, riegel_core::REMOTE_VERSION);
    }

    /// A format 3 copy with an entry that is not a format 3 entry is
    /// Malformed for sync and for repair alike.
    #[test]
    fn an_invalid_format_3_entry_is_malformed_for_sync_and_repair() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let vault = a.vault();
        let bad = [serde_json::json!({"id": "not a uuid"})];
        put_raw(
            &config,
            vault.vault_id(),
            &serde_json::to_vec(&vault.to_remote_format3(&bad).unwrap()).unwrap(),
        );
        assert_eq!(problem(&a.sync().unwrap_err()), Problem::RemoteDamaged);
        assert_eq!(repair_check(&a.store, &a.key()).unwrap().case, RepairCase::Damaged);
    }

    /// A repair counts what it uploaded as synced (nothing left pending).
    #[test]
    fn a_repair_marks_its_upload_synced() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        a.add("not synced yet");
        assert!(a.vault().unsynced_changes() > 0);
        put_raw(&config, a.vault().vault_id(), b"garbage");
        let plan = repair_check(&a.store, &a.key()).unwrap();
        repair(&a.store, &a.key(), &plan).unwrap();
        assert_eq!(a.vault().unsynced_changes(), 0);
    }

    /// A version 2 device that meets a copy from a newer Riegel is told to
    /// update, not to pair again.
    #[test]
    fn a_legacy_device_reports_a_newer_remote_version() {
        let (url, _) = fake_s3_with(|m| match m {
            "GET" => (
                "200 OK",
                // A newer envelope that lacks fields this build needs.
                br#"{"version":5,"something":"else"}"#.to_vec(),
            ),
            _ => ("200 OK", Vec::new()),
        });
        let d = Device::new();
        std::fs::write(d.store.path(), include_str!("../tests/fixtures/v2-synced-a.json")).unwrap();
        let mut v = d.store.unlock_password("master").unwrap();
        d.store
            .modify(&mut v, |v| {
                v.set_sync_config(Some(config_for(url)));
                Ok(())
            })
            .unwrap();
        let err = sync(&d.store, v.key()).unwrap_err();
        assert_eq!(problem(&err), Problem::NewerVersion, "{err:#}");
    }

    /// After the upgrade a format 3 copy put back is a rollback for sync and
    /// for repair alike (classified in verification).
    #[test]
    fn a_format_3_copy_after_the_upgrade_is_a_rollback_for_sync_and_repair() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        a.add("x");
        a.sync().unwrap();
        let vault = a.vault();
        let v3 = serde_json::to_vec(&vault.to_remote_format3(vault.entries()).unwrap()).unwrap();
        put_raw(&config, vault.vault_id(), &v3);
        assert_eq!(problem(&a.sync().unwrap_err()), Problem::Rollback);
        assert_eq!(repair_check(&a.store, &a.key()).unwrap().case, RepairCase::Rollback);
    }

    /// Recovering against a format 3 copy (no device has synced with this
    /// build yet) gets its entries, and the upload that registers the new
    /// device is format 4 with them.
    #[test]
    fn recovering_against_a_format_3_copy_keeps_its_entries() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        a.add("kept");
        a.sync().unwrap();
        let kit = crate::pairing::create_recovery_kit(&a.store, &a.key()).unwrap();
        let vault = a.vault();
        let entries = vault.entries().to_vec();
        let v3 = serde_json::to_vec(&vault.to_remote_format3(&entries).unwrap()).unwrap();
        put_raw(&config, vault.vault_id(), &v3);
        let n = Device::new();
        let recovered = crate::pairing::recover(&n.store, &kit, "pw", fast_kdf(), "New Mac").unwrap();
        let mut names: Vec<_> = recovered.entries().iter().map(|e| e.name.clone()).collect();
        names.sort();
        assert!(names.contains(&"kept".to_owned()), "{names:?}");
        let (body, _) = remote_object(&config, vault.vault_id()).unwrap();
        let file = RemoteFile::parse(&body).unwrap();
        assert_eq!(file.version, riegel_core::REMOTE_VERSION);
        assert!(n.names().contains(&"kept".to_owned()));
        a.sync().unwrap();
        assert!(a.names().contains(&"kept".to_owned()));
    }

    #[test]
    fn repair_replaces_a_damaged_copy_and_others_follow() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let b = pair(&a, "Phone");
        let vault_id = a.vault().vault_id();
        assert!(repair_check(&a.store, &a.key()).is_err(), "a fine copy is not repaired");
        put_raw(&config, vault_id, b"garbage");
        assert_eq!(problem(&b.sync().unwrap_err()), Problem::RemoteDamaged);
        assert_eq!(repair_check(&a.store, &a.key()).unwrap().case, RepairCase::Damaged);
        assert_eq!(
            repair(&a.store, &a.key(), &repair_check(&a.store, &a.key()).unwrap()).unwrap(),
            2
        );
        assert!(b.sync().is_ok());
        assert_eq!(b.epoch(), 2);
        delete_raw(&config, vault_id);
        assert_eq!(repair_check(&b.store, &b.key()).unwrap().case, RepairCase::Missing);
        assert_eq!(
            repair(&b.store, &b.key(), &repair_check(&b.store, &b.key()).unwrap()).unwrap(),
            3
        );
        a.sync().unwrap();
        assert_eq!(a.epoch(), 3);
        // Not from a device that may have been removed.
        remove_device(&a.store, &a.key(), b.device_id(), false).unwrap();
        let err = repair_check(&b.store, &b.key()).unwrap_err();
        assert_eq!(problem(&err), Problem::CannotOpen, "{err:#}");
    }

    #[test]
    fn version_2_vaults_are_upgraded_by_the_first_device_and_others_must_pair() {
        let Some(config) = s3() else { return };
        let v2_remote = include_str!("../tests/fixtures/v2-remote.json").trim();
        let vault_id = serde_json::from_str::<serde_json::Value>(v2_remote).unwrap()["vault_id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap();
        let _cleanup = Cleanup(config.clone(), vec![config.object_key(vault_id)]);
        put_raw(&config, vault_id, v2_remote.as_bytes());
        let device = |fixture: &str| {
            let d = Device::new();
            std::fs::write(d.store.path(), fixture).unwrap();
            let mut v = d.store.unlock_password("master").unwrap();
            assert_eq!(v.membership(), Membership::Legacy);
            d.store
                .modify(&mut v, |v| {
                    v.set_sync_config(Some(config.clone()));
                    Ok(())
                })
                .unwrap();
            (d, v.key().clone())
        };
        let (a, a_key) = device(include_str!("../tests/fixtures/v2-synced-a.json"));
        let (b, b_key) = device(include_str!("../tests/fixtures/v2-synced-b.json"));
        assert_eq!(*a_key, *b_key, "one shared v2 key");

        // A upgrades: merged, a device of its own, a fresh epoch-1 key.
        assert!(sync(&a.store, &a_key).unwrap().pushed);
        let upgraded = Vault::unlock_with_key(&a.store.load().unwrap(), a_key.clone()).unwrap();
        assert!(matches!(upgraded.membership(), Membership::Member { epoch: 1, .. }));
        assert_eq!(upgraded.devices().len(), 1);
        let (body, _) = remote_object(&config, vault_id).unwrap();
        let file = RemoteFile::parse(&body).unwrap();
        assert_eq!((file.version, file.epoch), (riegel_core::REMOTE_VERSION, 1));
        assert!(upgraded.open_remote(&file).is_ok());
        let mut names: Vec<_> = upgraded.entries().iter().map(|e| e.name.clone()).collect();
        names.sort();
        assert_eq!(names, ["base", "unsynced on a"]);

        // B holds only the old shared key: told to pair again; nothing lost or uploaded.
        let b_before = std::fs::read(b.store.path()).unwrap();
        let err = sync(&b.store, &b_key).unwrap_err();
        assert_eq!(problem(&err), Problem::NeedsPairing, "{err:#}");
        assert_eq!(std::fs::read(b.store.path()).unwrap(), b_before);
        assert_eq!(remote_object(&config, vault_id).unwrap().0, body);
        let b_vault = Vault::unlock_with_key(&b.store.load().unwrap(), b_key.clone()).unwrap();
        assert_eq!(b_vault.entries().len(), 2);
        // Also when the per-device copy is format 3 (upgraded by an older build).
        let entries = upgraded.entries().to_vec();
        let v3 = serde_json::to_vec(&upgraded.to_remote_format3(&entries).unwrap()).unwrap();
        put_raw(&config, vault_id, &v3);
        let err = sync(&b.store, &b_key).unwrap_err();
        assert_eq!(problem(&err), Problem::NeedsPairing, "{err:#}");
        put_raw(&config, vault_id, &body);

        // A version 2 copy put back afterwards is a rollback for A.
        put_raw(&config, vault_id, v2_remote.as_bytes());
        assert_eq!(problem(&sync(&a.store, &a_key).unwrap_err()), Problem::Rollback);
    }

    #[test]
    fn a_v2_vault_with_an_unfinished_rotation_upgrades_with_its_previous_key() {
        let Some(config) = s3() else { return };
        let v2_remote = include_str!("../tests/fixtures/v2-rotated-remote.json").trim();
        let vault_id: Uuid = serde_json::from_str::<serde_json::Value>(v2_remote).unwrap()["vault_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let _cleanup = Cleanup(config.clone(), vec![config.object_key(vault_id)]);
        put_raw(&config, vault_id, v2_remote.as_bytes());
        let d = Device::new();
        std::fs::write(d.store.path(), include_str!("../tests/fixtures/v2-rotated-local.json")).unwrap();
        let mut v = d.store.unlock_password("master").unwrap();
        d.store
            .modify(&mut v, |v| {
                v.set_sync_config(Some(config.clone()));
                Ok(())
            })
            .unwrap();
        assert!(sync(&d.store, v.key()).unwrap().pushed);
        assert_eq!(d.store.unlock_password("master").unwrap().epoch(), 1);
    }

    // ---- without S3 ---------------------------------------------------------

    /// A member vault with sync pointing at `endpoint`, as `init` leaves it
    /// before its first upload.
    fn device_for(endpoint: String) -> Device {
        let d = Device::new();
        let mut vault = d.create();
        let (secret, public) = kem::generate();
        d.store
            .modify(&mut vault, |v| {
                v.set_sync_config(Some(config_for(endpoint)));
                v.begin_sync(new_device("Mac", &public, None), &secret, &new_key());
                Ok(())
            })
            .unwrap();
        d
    }

    #[test]
    fn redirected_put_is_an_error() {
        let (url, seen) = fake_s3(|m| if m == "PUT" { "302 Found" } else { "200 OK" });
        let bucket = Bucket::new(&config_for(url)).unwrap();
        let err = bucket.put("x.json", b"body", Some(&Cond::Absent)).unwrap_err();
        assert!(format!("{err:#}").contains("302"), "{err:#}");
        assert_eq!(*seen.lock().unwrap(), ["PUT"]);
    }

    #[test]
    fn first_upload_after_a_forbidden_get_creates_the_copy() {
        let (url, seen) = fake_s3(|m| if m == "GET" { "403 Forbidden" } else { "200 OK" });
        let d = device_for(url);
        assert_eq!(
            d.sync().unwrap(),
            Summary {
                pulled: false,
                pushed: true
            }
        );
        assert_eq!(*seen.lock().unwrap(), ["GET", "PUT"]);
        assert!(!d.vault().may_create_remote());
    }

    #[test]
    fn forbidden_get_of_an_existing_object_reports_the_403() {
        let (url, seen) = fake_s3(|m| {
            if m == "GET" {
                "403 Forbidden"
            } else {
                "412 Precondition Failed"
            }
        });
        let err = device_for(url).sync().unwrap_err();
        assert!(
            format!("{err:#}").contains("HTTP 403") && format!("{err:#}").contains("s3:ListBucket"),
            "{err:#}"
        );
        assert_eq!(*seen.lock().unwrap(), ["GET", "PUT", "GET"]);
    }

    #[test]
    fn a_missing_copy_is_created_only_before_the_first_upload() {
        let (url, seen) = fake_s3(|m| if m == "GET" { "404 Not Found" } else { "200 OK" });
        let d = device_for(url);
        assert!(d.sync().unwrap().pushed);
        let err = d.sync().unwrap_err();
        assert_eq!(problem(&err), Problem::RemoteMissing, "{err:#}");
        assert_eq!(*seen.lock().unwrap(), ["GET", "PUT", "GET"]);
    }

    #[test]
    fn a_damaged_remote_copy_uploads_nothing() {
        for body in [
            &b"<html>not a vault</html>"[..],
            b"{\"version\":3}",
            b"{\"version\":3,\"vault_id\":\"00000000-0000-0000-0000-000000000000\",\"epoch\":1,\"data\":\"%%\"}",
        ] {
            let get = body.to_vec();
            let (url, seen) = fake_s3_with(move |m| match m {
                "GET" => ("200 OK", get.clone()),
                _ => ("200 OK", Vec::new()),
            });
            let d = device_for(url);
            d.add("local");
            let err = d.sync().unwrap_err();
            assert_eq!(problem(&err), Problem::RemoteDamaged, "{err:#}");
            assert_eq!(*seen.lock().unwrap(), ["GET"], "nothing uploaded");
        }
    }

    #[test]
    fn disable_waits_for_a_running_sync() {
        let (url, _) = fake_s3(|m| if m == "GET" { "404 Not Found" } else { "200 OK" });
        let a = device_for(url);
        let (key, path) = (a.key(), a.store.path().to_owned());
        let order = Arc::new(Mutex::new(Vec::new()));
        let (started, wait_started) = mpsc::channel();
        let (release, wait_release) = mpsc::channel::<()>();
        let log = order.clone();
        let running = std::thread::spawn(move || {
            let store = VaultStore::at(path);
            let _sync = SyncLock::take(&store).unwrap();
            let summary = run(&store, &key, &mut None, &mut || {
                started.send(()).unwrap();
                let _ = wait_release.recv();
            });
            log.lock().unwrap().push("sync");
            summary
        });
        wait_started.recv().unwrap();
        // An edit isn't blocked by the sync lock.
        a.add("edited meanwhile");
        let (disabled, wait_disabled) = mpsc::channel();
        let (log, path) = (order.clone(), a.store.path().to_owned());
        let mut vault = a.vault();
        let disabler = std::thread::spawn(move || {
            disable(&VaultStore::at(path), &mut vault).unwrap();
            log.lock().unwrap().push("disable");
            disabled.send(()).unwrap();
        });
        assert!(
            wait_disabled.recv_timeout(Duration::from_millis(200)).is_err(),
            "sync off did not wait"
        );
        release.send(()).unwrap();
        disabler.join().unwrap();
        assert!(running.join().unwrap().unwrap().pushed);
        assert_eq!(*order.lock().unwrap(), ["sync", "disable"]);
        assert!(a.sync().is_err());
    }

    #[test]
    fn sync_lock_keeps_the_legacy_name_older_builds_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("vault.json"));
        let _ours = SyncLock::take(&store).unwrap();
        let theirs = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.path().join("vault.sync-lock"))
            .unwrap();
        assert!(matches!(theirs.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
    }

    #[test]
    fn delete_local_waits_for_writers_and_nothing_writes_it_back() {
        let d = Device::new();
        let path = d.store.path().to_owned();
        let mut vault = d.create();
        let held = SyncLock::take(&d.store).unwrap();
        let (done, wait_done) = mpsc::channel();
        let deleter = {
            let path = path.clone();
            std::thread::spawn(move || {
                delete_local(&VaultStore::at(path)).unwrap();
                done.send(()).unwrap();
            })
        };
        assert!(
            wait_done.recv_timeout(Duration::from_millis(200)).is_err(),
            "deleted during a sync"
        );
        drop(held);
        deleter.join().unwrap();
        assert!(!path.exists());
        assert!(side_file(&path, "lock").exists() && side_file(&path, "sync-lock").exists());
        assert!(
            d.store
                .modify(&mut vault, |v| Ok(v.add(EntryInput::default()).id))
                .is_err()
        );
        assert!(sync(&d.store, vault.key()).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn sync_lock_file_is_never_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultStore::at(dir.path().join("x.sync-lock"));
        store.create_with(|| Ok(Vault::create("pw", fast_kdf())?)).unwrap();
        let lock = SyncLock::take(&store).unwrap();
        assert!(dir.path().join("x.sync-lock.sync-lock").exists());
        store
            .modify(&mut store.unlock_password("pw").unwrap(), |_| Ok(()))
            .unwrap();
        drop(lock);
        assert!(store.unlock_password("pw").is_ok());
    }

    #[test]
    fn probe_reports_a_forbidden_read_as_a_permission_problem() {
        let mut puts = 0;
        let (endpoint, _) = fake_s3_with(move |m| match m {
            "GET" => ("403 Forbidden", Vec::new()),
            "PUT" => {
                puts += 1;
                (if puts == 1 { "200 OK" } else { "412 Precondition Failed" }, Vec::new())
            }
            _ => ("204 No Content", Vec::new()),
        });
        let e = probe(&config_for(endpoint)).unwrap_err();
        let err = format!("{e:#}");
        assert!(err.contains("HTTP 403") && err.contains("s3:GetObject"), "{err}");
        assert!(!err.contains("changed the test object"), "{err}");
        assert_eq!(Problem::of(&e), Problem::AccessDenied);
    }

    #[test]
    fn failures_are_classified_for_the_user() {
        let problem_of = |respond: fn(&str) -> &'static str| {
            let (url, _) = fake_s3(respond);
            Problem::of(&probe(&config_for(url)).unwrap_err())
        };
        assert_eq!(problem_of(|_| "403 Forbidden"), Problem::AccessDenied);
        assert_eq!(problem_of(|_| "404 Not Found"), Problem::NoSuchBucket);
        assert_eq!(problem_of(|_| "301 Moved Permanently"), Problem::WrongEndpoint);
        assert_eq!(problem_of(|_| "200 OK"), Problem::NoConditionalWrites);
        assert_eq!(problem_of(|_| "500 Internal Server Error"), Problem::Other);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        assert_eq!(Problem::of(&probe(&config_for(url)).unwrap_err()), Problem::Unreachable);
        let mut plain_http = config_for("http://s3.example.com".into());
        assert_eq!(Problem::of(&probe(&plain_http).unwrap_err()), Problem::InvalidSettings);
        plain_http.endpoint = "https://s3.example.com".into();
        plain_http.prefix = "../".into();
        assert_eq!(Problem::of(&probe(&plain_http).unwrap_err()), Problem::InvalidSettings);
        let core = |r: Rejected| Problem::of(&anyhow::Error::from(riegel_core::Error::from(r)).context("x"));
        assert_eq!(core(Rejected::NoWrap), Problem::CannotOpen);
        assert_eq!(core(Rejected::Removed), Problem::Removed);
        assert_eq!(core(Rejected::NeedsPairing), Problem::NeedsPairing);
        assert_eq!(core(Rejected::Rollback { remote: 1, local: 2 }), Problem::Rollback);
        assert_eq!(core(Rejected::Unverified), Problem::RemoteDamaged);
        assert_eq!(Problem::of(&RemoteMissing.into()), Problem::RemoteMissing);
        assert_eq!(
            Problem::of(&anyhow::Error::from(riegel_core::Error::Version(9)).context("x")),
            Problem::NewerVersion
        );
    }

    #[test]
    fn init_tells_a_failed_probe_from_a_failed_first_sync() {
        // Probe: create, two refused conditional writes, read back, delete;
        // the existence check finds nothing; then the first upload's GET fails.
        let mut calls = 0;
        let (url, _) = fake_s3_with(move |m| {
            calls += 1;
            match (calls, m) {
                (1, "PUT") => ("200 OK", Vec::new()),
                (2 | 3, "PUT") => ("412 Precondition Failed", Vec::new()),
                (4, "GET") => ("200 OK", b"first".to_vec()),
                (5, "DELETE") => ("204 No Content", Vec::new()),
                (6, "GET") => ("404 Not Found", Vec::new()),
                _ => ("500 Internal Server Error", Vec::new()),
            }
        });
        let d = Device::new();
        let mut vault = d.create();
        let err = init(&d.store, &mut vault, config_for(url.clone()), "Mac").unwrap_err();
        assert!(err.is::<FirstSyncFailed>(), "{err:#}");
        assert!(
            d.vault().sync_config().is_some(),
            "set up despite the failed first sync"
        );
        assert!(d.vault().may_create_remote());
        let err = init(&d.store, &mut d.vault(), config_for(url), "Mac").unwrap_err();
        assert!(format!("{err:#}").contains("already set up"), "{err:#}");

        let (url, _) = fake_s3(|_| "403 Forbidden");
        let e = Device::new();
        let mut vault = e.create();
        let err = init(&e.store, &mut vault, config_for(url), "Mac").unwrap_err();
        assert!(!err.is::<FirstSyncFailed>());
        assert_eq!(Problem::of(&err), Problem::AccessDenied);
        assert!(e.vault().sync_config().is_none());
    }

    #[test]
    fn probe_accepts_the_bucket() {
        let Some(config) = s3() else { return };
        probe(&config).unwrap();
    }

    #[test]
    fn a_change_is_refused_before_a_version_2_vault_is_upgraded() {
        let (url, seen) = fake_s3(|m| if m == "GET" { "404 Not Found" } else { "200 OK" });
        let d = Device::new();
        std::fs::write(d.store.path(), include_str!("../tests/fixtures/v2-synced-a.json")).unwrap();
        let mut v = d.store.unlock_password("master").unwrap();
        d.store
            .modify(&mut v, |v| {
                v.set_sync_config(Some(config_for(url)));
                Ok(())
            })
            .unwrap();
        let before = d.bytes();
        let err = rotate(&d.store, v.key(), &[]).unwrap_err();
        assert!(format!("{err:#}").contains("upgrade"), "{err:#}");
        assert_eq!(d.bytes(), before);
        assert_eq!(*seen.lock().unwrap(), ["GET"], "nothing uploaded");
        // A plain sync upgrades it.
        assert!(sync(&d.store, v.key()).unwrap().pushed);
        assert!(matches!(
            d.store.unlock_password("master").unwrap().membership(),
            Membership::Member { epoch: 1, .. }
        ));
    }

    #[test]
    fn an_oversized_object_is_its_own_problem_not_offline() {
        let big = vec![b' '; MAX_OBJECT_BYTES as usize + 1];
        let (url, seen) = fake_s3_with(move |m| match m {
            "GET" => ("200 OK", big.clone()),
            _ => ("200 OK", Vec::new()),
        });
        let d = device_for(url);
        d.add("local");
        let before = d.bytes();
        let err = d.sync().unwrap_err();
        assert_eq!(problem(&err), Problem::RemoteTooLarge, "{err:#}");
        assert_eq!(d.bytes(), before);
        assert_eq!(*seen.lock().unwrap(), ["GET"], "nothing uploaded");
    }

    /// A version 2 upgrade whose upload went through but whose local save
    /// was lost: the identity was saved before the upload, so the next sync
    /// opens the copy through its own wrap.
    #[test]
    fn an_upgrade_whose_local_save_is_lost_is_recovered_by_the_next_sync() {
        let d = Device::new();
        let dir = d.store.path().parent().unwrap().to_owned();
        let stored: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(
            include_str!("../tests/fixtures/v2-remote.json")
                .trim()
                .as_bytes()
                .to_vec(),
        ));
        let (bucket, lock_dir) = (stored.clone(), dir.clone());
        let mut puts = 0;
        let (url, _) = fake_s3_full(move |m, body| match m {
            "GET" => ("200 OK", bucket.lock().unwrap().clone()),
            "PUT" => {
                *bucket.lock().unwrap() = body;
                puts += 1;
                if puts == 1 {
                    // The local save after this upload fails.
                    set_read_only(&lock_dir, true);
                }
                ("200 OK", Vec::new())
            }
            _ => ("204 No Content", Vec::new()),
        });
        std::fs::write(d.store.path(), include_str!("../tests/fixtures/v2-synced-a.json")).unwrap();
        let mut v = d.store.unlock_password("master").unwrap();
        d.store
            .modify(&mut v, |v| {
                v.set_sync_config(Some(config_for(url)));
                Ok(())
            })
            .unwrap();
        let key = v.key().clone();
        assert!(sync(&d.store, &key).is_err(), "the save after the upload failed");
        set_read_only(&dir, false);
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert_eq!((file.version, file.epoch), (riegel_core::REMOTE_VERSION, 1));
        assert_eq!(
            d.store.unlock_password("master").unwrap().membership(),
            Membership::Legacy
        );

        // What the interrupted upload prepared, seen from the bucket side.
        let prepared = d
            .store
            .unlock_password("master")
            .unwrap()
            .upgraded()
            .unwrap()
            .device_id();
        assert!(sync(&d.store, &key).unwrap().pulled);
        let upgraded = d.store.unlock_password("master").unwrap();
        assert!(matches!(upgraded.membership(), Membership::Member { epoch: 1, .. }));
        assert_eq!(upgraded.device_id(), prepared, "the prepared device id is kept");
        assert_eq!(upgraded.log_device(), upgraded.device_id().unwrap());
        assert_eq!(upgraded.devices().len(), 1);
        assert!(
            upgraded
                .open_remote(&RemoteFile::parse(&stored.lock().unwrap()).unwrap())
                .is_ok()
        );
    }

    /// A bucket in memory: GET answers what the last PUT stored (404 before
    /// any), and `on_put` runs after each PUT with its number (1, 2, …).
    fn memory_bucket(mut on_put: impl FnMut(usize) + Send + 'static) -> (String, Arc<Mutex<Vec<u8>>>) {
        let stored = Arc::new(Mutex::new(Vec::new()));
        let bucket = stored.clone();
        let mut puts = 0;
        let (url, _) = fake_s3_full(move |m, body| match m {
            "GET" if bucket.lock().unwrap().is_empty() => ("404 Not Found", Vec::new()),
            "GET" => ("200 OK", bucket.lock().unwrap().clone()),
            "PUT" => {
                *bucket.lock().unwrap() = body;
                puts += 1;
                on_put(puts);
                ("200 OK", Vec::new())
            }
            _ => ("204 No Content", Vec::new()),
        });
        (url, stored)
    }

    /// A vault synced (not yet uploaded) by a build before the post-quantum
    /// keys: its only device has a P-256 key.
    fn p256_founder(d: &Device, config: SyncConfig) -> VaultKey {
        let v = d
            .store
            .create_with(|| {
                let mut v = Vault::create("pw", fast_kdf())?;
                v.set_sync_config(Some(config));
                let (secret, public) = kem::generate_with(kem::Alg::P256);
                let mut me = new_device("Old Mac", &public, None);
                me.alg = kem::ALG_P256.into();
                v.begin_sync(me, &secret, &new_key());
                Ok(v)
            })
            .unwrap();
        v.key().clone()
    }

    /// The first sync of an updated build re-keys a P-256 device: one more
    /// upload, after which no wrap is for a P-256 key.
    #[test]
    fn a_sync_rekeys_a_p256_device() {
        let d = Device::new();
        let (url, stored) = memory_bucket(|_| {});
        let key = p256_founder(&d, config_for(url));
        let old = d.vault().device_id().unwrap();
        assert!(d.vault().needs_rekey());
        assert!(sync(&d.store, &key).unwrap().pushed);
        let v = d.vault();
        assert!(!v.needs_rekey());
        assert_ne!(v.device_id(), Some(old));
        assert_eq!(v.epoch(), 2, "the re-key is a rotation");
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert_eq!(file.wraps.keys().copied().collect::<Vec<_>>(), [v.device_id().unwrap()]);
        assert!(v.devices().iter().find(|x| x.id == old).unwrap().is_removed());
        // The next sync has nothing to do.
        assert!(!sync(&d.store, &key).unwrap().pushed);
    }

    /// Edits a P-256 device has not uploaded yet go out only in the re-key's
    /// upload, never first under the old key.
    #[test]
    fn unsynced_edits_go_out_only_with_the_rekey() {
        let d = Device::new();
        let puts = Arc::new(Mutex::new(0));
        let counted = puts.clone();
        let (url, stored) = memory_bucket(move |n| *counted.lock().unwrap() = n);
        let key = p256_founder(&d, config_for(url));
        // Uploaded as a build before the re-key would (no re-key).
        assert!(run(&d.store, &key, &mut None, &mut || {}).unwrap().pushed);
        assert_eq!(*puts.lock().unwrap(), 1);
        d.add("made after the update");
        let summary = sync(&d.store, &key).unwrap();
        assert!(summary.pushed);
        assert_eq!(*puts.lock().unwrap(), 2, "one upload: the edit and the re-key together");
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert_eq!(file.epoch, 2);
        assert!(d.vault().open_remote(&file).is_ok());
    }

    /// A device chosen for removal before the planning sync re-keyed it:
    /// the plan is for the entry that replaced it.
    #[test]
    fn a_removal_planned_across_a_rekey_targets_the_new_entry() {
        let d = Device::new();
        let (url, _) = memory_bucket(|_| {});
        let key = p256_founder(&d, config_for(url));
        assert!(run(&d.store, &key, &mut None, &mut || {}).unwrap().pushed);
        let old = d.device_id();
        let plan = plan_removal(&d.store, &key, old).unwrap();
        assert!(plan.this_device);
        assert_eq!(Some(plan.target.id), d.vault().device_id());
        assert_ne!(plan.target.id, old);
    }

    /// The re-key's upload went out, the save after it failed: the next sync
    /// takes the prepared key, whose wrap is in the bucket.
    #[test]
    fn a_rekey_whose_local_save_is_lost_is_recovered_by_the_next_sync() {
        let d = Device::new();
        let dir = d.store.path().parent().unwrap().to_owned();
        let lock_dir = dir.clone();
        // The first sync's only upload carries the re-key.
        let (url, stored) = memory_bucket(move |n| {
            if n == 1 {
                set_read_only(&lock_dir, true);
            }
        });
        let key = p256_founder(&d, config_for(url));
        assert!(sync(&d.store, &key).is_err(), "the save after the re-key failed");
        set_read_only(&dir, false);
        let lost = d.vault();
        assert!(lost.needs_rekey(), "still the old key locally");
        let prepared = lost.rekeyed().unwrap().device_id();
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert!(file.wraps.contains_key(&prepared.unwrap()));

        assert!(sync(&d.store, &key).unwrap().pulled);
        let v = d.vault();
        assert_eq!(v.device_id(), prepared);
        assert!(!v.needs_rekey() && v.rekeyed().is_none());
        assert_eq!(v.epoch(), 2);
        assert!(
            v.open_remote(&RemoteFile::parse(&stored.lock().unwrap()).unwrap())
                .is_ok()
        );
    }

    fn set_read_only(dir: &std::path::Path, read_only: bool) {
        use std::os::unix::fs::PermissionsExt;
        let mode = if read_only { 0o500 } else { 0o700 };
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// G5, pinned: a device that has not seen a removal and repairs a
    /// damaged copy wraps the new key for the removed device too. The
    /// confirmation names it.
    #[test]
    fn a_repair_from_a_stale_device_names_everyone_who_gets_the_key() {
        let stored: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(b"garbage".to_vec()));
        let bucket = stored.clone();
        let (url, _) = fake_s3_full(move |m, body| match m {
            "GET" => ("200 OK", bucket.lock().unwrap().clone()),
            "PUT" => {
                *bucket.lock().unwrap() = body;
                ("200 OK", Vec::new())
            }
            _ => ("204 No Content", Vec::new()),
        });
        let d = device_for(url);
        let (_, public) = kem::generate();
        let r = new_device("Removed elsewhere", &public, None);
        let r_id = r.id;
        d.store
            .modify(&mut d.vault(), |v| {
                v.add_device(r);
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        let plan = repair_check(&d.store, &d.key()).unwrap();
        assert_eq!(plan.case, RepairCase::Damaged);
        let mut names: Vec<_> = plan.devices.iter().map(|d| d.name.as_str()).collect();
        names.sort();
        assert_eq!(names, ["Mac", "Removed elsewhere"]);
        // A device added after the confirmation: refused, nothing uploaded.
        let (_, other) = kem::generate();
        d.store
            .modify_with_key(&d.key(), |v| {
                v.add_device(new_device("Added later", &other, None));
                Ok(())
            })
            .unwrap();
        let err = repair(&d.store, &d.key(), &plan).unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&RepairChanged::Devices), "{err:#}");
        assert_eq!(*stored.lock().unwrap(), b"garbage");
        repair(&d.store, &d.key(), &repair_check(&d.store, &d.key()).unwrap()).unwrap();
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert!(file.wraps.contains_key(&r_id), "the boundary this test pins");
    }

    /// A removal whose first upload loses the race re-reads a copy in which
    /// the device is not removed; the removal is applied after that merge,
    /// so the uploaded wraps still leave it out.
    #[test]
    fn a_removal_retried_after_a_lost_race_still_leaves_the_device_out() {
        let d = device_for("http://127.0.0.1:1".into());
        let (_, public) = kem::generate();
        let r = new_device("Lost phone", &public, None);
        let r_id = r.id;
        d.store
            .modify(&mut d.vault(), |v| {
                v.add_device(r);
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        let ours = serde_json::to_vec(&d.vault().to_remote().unwrap()).unwrap();
        // What another device wrote meanwhile: same epoch, R not removed, one more entry.
        let mut other = d.vault();
        let mut input = EntryInput::default();
        input.name = "written meanwhile".into();
        other.add(input);
        let theirs = serde_json::to_vec(&other.to_remote().unwrap()).unwrap();
        let stored = Arc::new(Mutex::new(ours));
        let bucket = stored.clone();
        let mut puts = 0;
        let (url, _) = fake_s3_full(move |m, body| match m {
            "GET" => ("200 OK", bucket.lock().unwrap().clone()),
            "PUT" => {
                puts += 1;
                if puts == 1 {
                    *bucket.lock().unwrap() = theirs.clone();
                    ("412 Precondition Failed", Vec::new())
                } else {
                    *bucket.lock().unwrap() = body;
                    ("200 OK", Vec::new())
                }
            }
            _ => ("204 No Content", Vec::new()),
        });
        d.store
            .modify(&mut d.vault(), |v| {
                v.set_sync_config(Some(config_for(url)));
                Ok(())
            })
            .unwrap();
        let removed = remove_devices(&d.store, &d.key(), &[r_id], false, false).unwrap();
        assert_eq!(removed.len(), 1);
        let file = RemoteFile::parse(&stored.lock().unwrap()).unwrap();
        assert_eq!(file.epoch, 2);
        assert!(!file.wraps.contains_key(&r_id));
        assert!(d.names().contains(&"written meanwhile".to_string()));
        assert!(
            d.vault()
                .devices()
                .iter()
                .find(|dv| dv.id == r_id)
                .unwrap()
                .is_removed()
        );
    }

    #[test]
    fn repair_refuses_a_newer_format_and_handles_unreadable_or_oversized_copies() {
        // A newer version's copy, in a layout this version can't parse.
        let (url, _) = fake_s3_with(|m| match m {
            "GET" => ("200 OK", br#"{"version":5,"something":"else"}"#.to_vec()),
            _ => ("200 OK", Vec::new()),
        });
        let d = device_for(url);
        d.store
            .modify_with_key(&d.key(), |v| {
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        assert_eq!(
            problem(&repair_check(&d.store, &d.key()).unwrap_err()),
            Problem::NewerVersion
        );

        // 403 on GET (no ListBucket): a create-only repair.
        let (url, seen) = fake_s3(|m| if m == "GET" { "403 Forbidden" } else { "200 OK" });
        let d = device_for(url);
        d.store
            .modify_with_key(&d.key(), |v| {
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        assert_eq!(repair_check(&d.store, &d.key()).unwrap().case, RepairCase::Unreadable);
        assert_eq!(
            repair(&d.store, &d.key(), &repair_check(&d.store, &d.key()).unwrap()).unwrap(),
            2
        );
        assert_eq!(seen.lock().unwrap().last().map(String::as_str), Some("PUT"));

        // Over the size limit: replaced conditionally on the ETag of that GET.
        let mut big = br#"{"version":3,"data":""#.to_vec();
        big.resize(MAX_OBJECT_BYTES as usize + 1, b'x');
        let (url, seen) = fake_s3_with(move |m| match m {
            "GET" => ("200 OK", big.clone()),
            _ => ("200 OK", Vec::new()),
        });
        let d = device_for(url);
        d.store
            .modify_with_key(&d.key(), |v| {
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        assert_eq!(repair_check(&d.store, &d.key()).unwrap().case, RepairCase::Damaged);
        repair(&d.store, &d.key(), &repair_check(&d.store, &d.key()).unwrap()).unwrap();
        let seen = seen.lock().unwrap().clone();
        assert!(
            !seen.contains(&"HEAD".to_string()) && seen.last().map(String::as_str) == Some("PUT"),
            "{seen:?}"
        );
        // Oversized and of a newer format, or of no recognisable one: refused.
        for start in [&br#"{"version":5,"#[..], &b"<garbage"[..]] {
            let mut big = start.to_vec();
            big.resize(MAX_OBJECT_BYTES as usize + 1, b'x');
            let (url, seen) = fake_s3_with(move |m| match m {
                "GET" => ("200 OK", big.clone()),
                _ => ("200 OK", Vec::new()),
            });
            let d = device_for(url);
            d.store
                .modify_with_key(&d.key(), |v| {
                    v.confirm_upload();
                    Ok(())
                })
                .unwrap();
            assert!(repair_check(&d.store, &d.key()).is_err());
            assert!(!seen.lock().unwrap().contains(&"PUT".to_string()), "nothing replaced");
        }
    }

    #[test]
    fn a_removal_plan_that_no_longer_matches_removes_nothing() {
        let (url, _) = fake_store(|_| false);
        let d = device_for(url);
        let (_, p1) = kem::generate();
        let lost = new_device("Lost phone", &p1, None);
        let lost_id = lost.id;
        d.store
            .modify_with_key(&d.key(), |v| {
                v.add_device(lost);
                Ok(())
            })
            .unwrap();
        d.sync().unwrap();
        let plan = plan_removal(&d.store, &d.key(), lost_id).unwrap();
        assert!(!plan.this_device);
        assert_eq!(plan.remaining.len(), 1);
        // Meanwhile the lost phone paired another device (seen on the next sync).
        let (_, p2) = kem::generate();
        let added = new_device("Paired by it", &p2, Some(lost_id));
        d.store
            .modify_with_key(&d.key(), |v| {
                v.add_device(added);
                Ok(())
            })
            .unwrap();
        let before = d.epoch();
        let err = execute_removal(&d.store, &d.key(), &plan, false, false).unwrap_err();
        assert!(err.is::<RemovalChanged>(), "{err:#}");
        assert_eq!(d.epoch(), before, "nothing removed");
        // A fresh plan shows it and goes through.
        let plan = plan_removal(&d.store, &d.key(), lost_id).unwrap();
        assert_eq!(plan.added.len(), 1);
        let removed = execute_removal(&d.store, &d.key(), &plan, true, false).unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(d.epoch(), before + 1);
    }

    #[test]
    fn the_default_device_name_is_readable() {
        let name = default_device_name();
        assert!(!name.is_empty() && name.parse::<Uuid>().is_err(), "{name}");
    }

    /// A repair confirmed as create-only (the copy read as 403) never
    /// becomes a replacement when the copy shows up readable meanwhile.
    #[test]
    fn a_confirmed_create_only_repair_never_overwrites() {
        let readable = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = readable.clone();
        let (url, seen) = fake_s3_with(move |m| match m {
            "GET" if flag.load(std::sync::atomic::Ordering::SeqCst) => ("200 OK", b"garbage".to_vec()),
            "GET" => ("403 Forbidden", Vec::new()),
            _ => ("200 OK", Vec::new()),
        });
        let d = device_for(url);
        d.store
            .modify_with_key(&d.key(), |v| {
                v.confirm_upload();
                Ok(())
            })
            .unwrap();
        let plan = repair_check(&d.store, &d.key()).unwrap();
        assert_eq!(plan.case, RepairCase::Unreadable);
        readable.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = repair(&d.store, &d.key(), &plan).unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&RepairChanged::Copy), "{err:#}");
        assert!(!seen.lock().unwrap().contains(&"PUT".to_string()), "nothing uploaded");
    }

    /// A version number cut off where the read stopped is unknown, not the
    /// digits that happen to be there.
    #[test]
    fn a_version_cut_at_the_boundary_is_unknown() {
        assert_eq!(leading_version(b"{\"version\":3,\"x\":1}"), Some(3));
        assert_eq!(leading_version(b"{ \"version\" : 30 }"), Some(30));
        assert_eq!(leading_version(b"{\"version\":3"), None);
        let mut long = b"{\"version\":".to_vec();
        long.resize(255, b' ');
        long.extend_from_slice(b"30,");
        assert_eq!(leading_version(&long), None, "\"3\" of 30 at byte 256");
        assert_eq!(leading_version(b"{\"version\":3x}"), None);
    }
}
