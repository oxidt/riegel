//! Pairing a new device (N) from an existing one (E) through the bucket, and
//! the recovery kit. Each step returns data, so a UI can drive them; the CLI
//! (`riegel sync pair` / `riegel sync join`) runs them in a row. The
//! messages and their crypto are `riegel_core::pairing`; the flow is in
//! `docs/sync-protocol.md`.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use riegel_core::kem::{self, KemSecret};
use riegel_core::pairing::{
    self, CODE_ATTEMPTS, OFFER_TTL_SECS, Offer, PairRequest, PairResponse, RecoveryKit, code_matches, confirmation_code,
};
use riegel_core::{
    Anchor, Device, KdfParams, Membership, PendingOffer, RemoteFile, SyncConfig, Vault, VaultKey, now_ms,
};
use rusty_s3::{Credentials, S3Action};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::store::VaultStore;
use crate::sync::{self, Bucket, Cond, Got, SyncLock, agent, get_url, new_device, put_url, s3_bucket, unlock};

/// Typed codes an offer allows before it is void.
pub const CODE_ATTEMPTS_LEFT: u32 = CODE_ATTEMPTS;

/// Why a pairing step failed, beyond network and bucket errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingError {
    /// The offer is older than its 10 minutes.
    Expired,
    /// Another device already answered this offer (create-only refused).
    AlreadyUsed,
    /// Three wrong codes, or already approved: make a new offer.
    Void,
    /// The typed code does not match; `left` attempts remain.
    WrongCode { left: u32 },
    /// The request in the bucket can't be read with the offer's secret.
    BadRequest,
    /// The approving device said no (rejected, or three wrong codes).
    Refused,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired => f.write_str("the pairing offer expired — create a new one with `riegel sync pair`"),
            Self::AlreadyUsed => f.write_str(
                "this pairing code was already used by another device — create a new one with `riegel sync pair`",
            ),
            Self::Void => f.write_str("this pairing offer is no longer valid — create a new one"),
            Self::WrongCode { left: 0 } => {
                f.write_str("wrong code; the offer is now void — create a new one with `riegel sync pair`")
            }
            Self::WrongCode { left } => write!(f, "wrong code ({left} attempt(s) left)"),
            Self::Refused => {
                f.write_str("the other device refused this request (rejected, or the code was typed wrong three times)")
            }
            Self::BadRequest => {
                f.write_str("the pairing request can't be read (not made from this offer) — create a new offer")
            }
        }
    }
}

impl std::error::Error for PairingError {}

fn now_secs() -> u64 {
    now_ms() / 1000
}

/// An offer on E, with what E needs for the following steps. Dropping it
/// leaves the bucket objects; call [`PairingOffer::cancel`] or
/// [`await_pickup`] to remove them.
pub struct PairingOffer {
    offer: Offer,
    text: Zeroizing<String>,
    config: SyncConfig,
    vault_name: Option<String>,
    attempts_left: u32,
    request: Option<(PairRequest, String)>,
    /// The device entry made for the request at the first approval; a retry
    /// after a failed step reuses it instead of adding the key twice.
    approved: Option<Device>,
    /// An approval was written to `.res`.
    answered: bool,
    /// The new device took it (`.res` is gone).
    picked_up: bool,
    /// [`PairingOffer::delete_at_expiry`] is waiting.
    cleanup_scheduled: bool,
    void: bool,
}

impl PairingOffer {
    /// `riegel-pair-1.…`: for the QR code or to paste. Contains no vault key
    /// and no S3 secret, but whoever has it within 10 minutes can ask to
    /// join (the typed code still decides).
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.offer.expires_at()
    }

    pub fn expired(&self) -> bool {
        now_secs() >= self.expires_at()
    }

    pub fn attempts_left(&self) -> u32 {
        self.attempts_left
    }

    fn check_usable(&self) -> Result<()> {
        if self.void {
            return Err(PairingError::Void.into());
        }
        if self.expired() {
            return Err(PairingError::Expired.into());
        }
        Ok(())
    }

    /// Says no to the pending request: N gets a refusal instead of waiting
    /// for the expiry. The offer is void afterwards; [`PairingOffer::cancel`]
    /// (or the expiry cleanup) removes the refusal again, so give N a few
    /// seconds to read it first.
    pub fn refuse(&mut self) -> Result<()> {
        self.void = true;
        let bucket = Bucket::new(&self.config)?;
        if let Some((request, _)) = &self.request {
            let body = pairing::seal_refusal(self.offer.id, request)?;
            bucket.put(&self.offer.response_object(), &body, None)?;
        }
        let _ = bucket.delete(&self.offer.request_object());
        Ok(())
    }

    /// Deletes the request and response objects (best effort).
    pub fn cancel(&mut self) {
        self.void = true;
        if let Ok(bucket) = Bucket::new(&self.config) {
            let _ = bucket.delete(&self.offer.request_object());
            // An approval nobody confirmed taking stays until the code
            // expires: the new device may still need it.
            if !self.answered || self.picked_up || self.expired() {
                let _ = bucket.delete(&self.offer.response_object());
            } else {
                self.delete_at_expiry();
            }
        }
    }

    /// Deletes the response once the code expired, while this process
    /// lives (once per offer); otherwise the next sync here does (see
    /// [`clean_up_expired`]).
    fn delete_at_expiry(&mut self) {
        if std::mem::replace(&mut self.cleanup_scheduled, true) {
            return;
        }
        let Ok(bucket) = Bucket::new(&self.config) else { return };
        let (object, expires_at) = (self.offer.response_object(), self.expires_at());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(expires_at.saturating_sub(now_secs())));
            let _ = bucket.delete(&object);
        });
    }
}

/// How long one sync may spend deleting expired pairing objects: about one
/// request timeout.
const CLEANUP_BUDGET: Duration = sync::TIMEOUT;

/// Deletes the objects of this vault's expired pairing offers (best effort:
/// each object on its own, an offer is forgotten once both are gone). Only
/// `pair/<id>.req|.res` under the vault's own prefix, derived from the ids
/// in the encrypted vault: nothing else can be deleted, and no listing.
/// `config` is the one the vault holds; the list is cleared whenever it
/// moves to another bucket. Caller holds the sync lock.
pub(crate) fn clean_up_expired(store: &VaultStore, key: &VaultKey, config: &SyncConfig, pending: &[PendingOffer]) {
    clean_up_within(store, key, config, pending, CLEANUP_BUDGET);
}

fn clean_up_within(
    store: &VaultStore,
    key: &VaultKey,
    config: &SyncConfig,
    pending: &[PendingOffer],
    budget: Duration,
) {
    let now = now_secs();
    let expired: Vec<&PendingOffer> = pending.iter().filter(|o| o.expires_at <= now).collect();
    if expired.is_empty() {
        return;
    }
    let Ok(bucket) = Bucket::new(config) else { return };
    // Bounded: it runs under the sync lock. Each request gets at most the
    // time left; it stops at the first sign that the server can't be
    // reached (a timeout included) and when the time is up. The rest stays
    // pending for the next sync. A refused object goes on to the next one.
    let deadline = std::time::Instant::now() + budget;
    let (mut gone, mut unfinished, mut progress) = (Vec::new(), Vec::new(), Vec::new());
    for offer in expired {
        let (mut tried, mut stop) = (false, false);
        let mut deleted = offer.deleted;
        for (i, object) in pairing::objects(&config.prefix, offer.id).iter().enumerate() {
            if deleted[i] {
                continue; // by an earlier cleanup
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                stop = true;
                break;
            }
            tried = true;
            match bucket.delete_within(object, left) {
                Ok(()) => deleted[i] = true,
                // Unreachable, or out of time: the rest waits too.
                Err(e) if sync::Problem::of(&e) == sync::Problem::Unreachable => {
                    stop = true;
                    break;
                }
                Err(_) => {}
            }
        }
        if deleted == [true, true] {
            gone.push(offer.id);
        } else if tried {
            unfinished.push(offer.id);
            if deleted != offer.deleted {
                progress.push((offer.id, deleted));
            }
        }
        if stop {
            break;
        }
    }
    // Tried and not finished goes behind the untried ones, so that one
    // stuck offer never keeps the others from their turn. Written only if
    // something changes.
    let reorders = pending
        .iter()
        .skip_while(|o| !unfinished.contains(&o.id))
        .any(|o| !unfinished.contains(&o.id));
    if gone.is_empty() && progress.is_empty() && !reorders {
        return;
    }
    let _ = store.modify_with_key(key, |v| {
        // Only for the bucket the deletes went to.
        if v.sync_config() == Some(config) {
            v.forget_pending_offers(&gone);
            for (id, deleted) in &progress {
                v.mark_pending_deleted(*id, *deleted);
            }
            v.postpone_pending_offers(&unfinished);
        }
        Ok(())
    });
}

/// Step 1 on E: syncs (E must be an up-to-date device of the vault), then
/// creates an offer valid for 10 minutes.
pub fn create_offer(store: &VaultStore, key: &VaultKey) -> Result<PairingOffer> {
    create_offer_for(store, key, OFFER_TTL_SECS)
}

pub(crate) fn create_offer_for(store: &VaultStore, key: &VaultKey, ttl_secs: u32) -> Result<PairingOffer> {
    sync::sync(store, key).context("sync first failed, so no pairing offer was made")?;
    let vault = unlock(store, key)?;
    if !matches!(vault.membership(), Membership::Member { .. }) {
        bail!("this vault is not synced — set up sync first (`riegel sync init`)");
    }
    let config = vault.sync_config().context("sync is not set up")?.clone();
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&*riegel_core::new_key());
    let mut offer = Offer {
        id: Uuid::new_v4(),
        secret,
        vault_id: vault.vault_id(),
        epoch: vault.epoch(),
        key_hash: vault.sync_key_hash().context("no sync key")?,
        signed_at: now_secs(),
        expires_in: ttl_secs,
        endpoint: config.endpoint.clone(),
        region: config.region.clone(),
        bucket: config.bucket.clone(),
        prefix: config.prefix.clone(),
        access_key_id: config.access_key_id.clone(),
        put_signature: [0; 32],
        get_signature: [0; 32],
    };
    offer.put_signature = signature(&signed_url(&offer, &config, Method::PutRequest)?)?;
    offer.get_signature = signature(&signed_url(&offer, &config, Method::GetResponse)?)?;
    let text = offer.encode()?;
    // Recorded in the vault before anything can reach the bucket, for the
    // cleanup after the expiry (see `clean_up_expired`).
    store.modify_with_key(key, |v| {
        if v.sync_config() != Some(&config) {
            bail!("the sync settings changed meanwhile — try again");
        }
        v.add_pending_offer(PendingOffer {
            id: offer.id,
            expires_at: offer.expires_at(),
            ..Default::default()
        });
        Ok(())
    })?;
    Ok(PairingOffer {
        offer,
        text,
        config,
        vault_name: crate::vaults::name_of(store.path()),
        attempts_left: CODE_ATTEMPTS,
        request: None,
        approved: None,
        answered: false,
        picked_up: false,
        cleanup_scheduled: false,
        void: false,
    })
}

#[derive(Clone, Copy)]
enum Method {
    /// PUT `.req`, create-only: `If-None-Match: *` is signed.
    PutRequest,
    /// GET `.res`.
    GetResponse,
}

/// The pre-signed URL for `method`, signed with `config`'s secret at the
/// offer's time. N signs with an empty secret and swaps in the offer's signature.
fn signed_url(offer: &Offer, config: &SyncConfig, method: Method) -> Result<url::Url> {
    let bucket = s3_bucket(config)?;
    let credentials = Credentials::new(config.access_key_id.clone(), config.secret_access_key.clone());
    let time = jiff::Timestamp::from_second(i64::try_from(offer.signed_at)?)?;
    let expires = Duration::from_secs(offer.expires_in.into());
    Ok(match method {
        Method::PutRequest => {
            let object = offer.request_object();
            let mut action = bucket.put_object(Some(&credentials), &object);
            action.headers_mut().insert("if-none-match", "*");
            action.sign_with_time(expires, &time)
        }
        Method::GetResponse => bucket
            .get_object(Some(&credentials), &offer.response_object())
            .sign_with_time(expires, &time),
    })
}

fn signature(url: &url::Url) -> Result<[u8; 32]> {
    let hex = url
        .query_pairs()
        .find(|(k, _)| k == "X-Amz-Signature")
        .context("the signed URL has no signature")?
        .1;
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2).context("short signature")?, 16)?;
    }
    Ok(out)
}

/// N's copy of a URL from the offer: rebuilt, with the offer's signature.
fn offer_url(offer: &Offer, method: Method) -> Result<String> {
    let config = offer.settings_without_secret();
    let url = signed_url(offer, &config, method)?;
    let ours = hex(&signature(&url)?);
    let theirs = hex(match method {
        Method::PutRequest => &offer.put_signature,
        Method::GetResponse => &offer.get_signature,
    });
    Ok(url
        .as_str()
        .replace(&format!("X-Amz-Signature={ours}"), &format!("X-Amz-Signature={theirs}")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What E shows before asking for the code.
#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub name: String,
}

/// Step 3 on E: the request, once N uploaded it (`None` until then).
pub fn fetch_request(offer: &mut PairingOffer) -> Result<Option<PendingRequest>> {
    offer.check_usable()?;
    if let Some((request, _)) = &offer.request {
        return Ok(Some(PendingRequest {
            name: request.name.clone(),
        }));
    }
    let bucket = Bucket::new(&offer.config)?;
    let body = match bucket.get(&offer.offer.request_object())? {
        Got::Object(body, _) => body,
        Got::Missing | Got::Forbidden => return Ok(None),
    };
    let request = match pairing::open_request(&offer.offer, &body) {
        Ok(request) => request,
        // The slot is taken by something unusable: this offer is dead.
        Err(e) => {
            offer.cancel();
            return Err(match e {
                // A build before the post-quantum keys, or one newer than
                // this: updating helps, a new offer doesn't.
                riegel_core::Error::OutdatedJoiner | riegel_core::Error::UnsupportedDevice(_) => e.into(),
                _ => PairingError::BadRequest.into(),
            });
        }
    };
    let code = confirmation_code(&offer.offer, &request)?;
    let name = request.name.clone();
    offer.request = Some((request, code));
    Ok(Some(PendingRequest { name }))
}

/// Step 4 on E, with the code the user typed from N's screen: adds N to the
/// device list, uploads the vault with a wrap for N (same epoch), then
/// writes the response for N. Three wrong codes void the offer. Returns N's
/// device entry.
pub fn approve(store: &VaultStore, key: &VaultKey, offer: &mut PairingOffer, typed_code: &str) -> Result<Device> {
    offer.check_usable()?;
    let (request, code) = offer.request.clone().context("no pairing request yet")?;
    if !code_matches(&code, typed_code) {
        offer.attempts_left = offer.attempts_left.saturating_sub(1);
        if offer.attempts_left == 0 {
            // Tell N, then the offer is void.
            let _ = offer.refuse();
        }
        return Err(PairingError::WrongCode {
            left: offer.attempts_left,
        }
        .into());
    }
    let me = unlock(store, key)?.device_id();
    let device = offer
        .approved
        .get_or_insert_with(|| Device {
            id: Uuid::new_v4(),
            name: request.name.clone(),
            alg: request.alg.clone(),
            kem_pub: request.kem_pub.clone(),
            added_at: now_ms(),
            added_by: me,
            removed_at: None,
            kind: None,
            replaces: None,
            unknown: Default::default(),
        })
        .clone();
    {
        let _sync = SyncLock::take(store)?;
        let mut add = |v: &mut Vault| -> Result<()> {
            v.add_device(device.clone());
            Ok(())
        };
        sync::run(store, key, &mut Some(&mut add), &mut || {})?;
    }
    let vault = unlock(store, key)?;
    let response = PairResponse {
        sync: offer.config.clone(),
        vault_id: vault.vault_id(),
        vault_name: offer.vault_name.clone(),
        device_id: device.id,
    };
    let body = pairing::seal_response(offer.offer.id, &request, &response)?;
    let bucket = Bucket::new(&offer.config)?;
    bucket.put(&offer.offer.response_object(), &body, None)?;
    // Used up only now: a failed upload above can be retried with this offer.
    offer.void = true;
    offer.answered = true;
    let _ = bucket.delete(&offer.offer.request_object());
    Ok(device)
}

/// What became of an approved request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pickup {
    /// The new device saved the vault and took the response.
    Joined,
    /// The response can't be read back (403): taken, or no permission to
    /// tell. Approved, but not confirmed; it stays until the code expires.
    Unconfirmed,
    /// Still there; ask again.
    Pending,
    /// The code expired before the new device took the response.
    NotPickedUp,
}

/// One look at whether N took the response (N deletes it once its vault is
/// saved). Short: hold no lock on the offer across calls.
pub fn check_pickup(offer: &mut PairingOffer) -> Result<Pickup> {
    let bucket = Bucket::new(&offer.config)?;
    Ok(match bucket.get(&offer.offer.response_object())? {
        // After the expiry a cleanup may have deleted it: not proof either.
        Got::Missing if offer.expired() => {
            offer.cancel();
            Pickup::Unconfirmed
        }
        Got::Missing => {
            offer.picked_up = true;
            offer.cancel();
            Pickup::Joined
        }
        // Without `s3:ListBucket` a deleted object reads 403, but so does a
        // missing permission: not proof that it joined. It goes at the
        // expiry, also when the dialog showing this stays open.
        Got::Forbidden => {
            offer.delete_at_expiry();
            Pickup::Unconfirmed
        }
        Got::Object(..) if offer.expired() => {
            offer.cancel();
            Pickup::NotPickedUp
        }
        Got::Object(..) => Pickup::Pending,
    })
}

/// Step 6 on E: [`check_pickup`] until it is no longer pending.
pub fn await_pickup(offer: &mut PairingOffer, poll: Duration) -> Result<Pickup> {
    loop {
        match check_pickup(offer)? {
            Pickup::Pending => std::thread::sleep(poll),
            done => return Ok(done),
        }
    }
}

/// N's side of a pairing in progress: its new key pair and the code to show.
pub struct JoinRequest {
    offer: Offer,
    /// This device's key: always [`kem::generate`]'s KEM.
    alg: kem::Alg,
    secret: KemSecret,
    code: String,
}

impl JoinRequest {
    /// The 6 digits to show; the user types them on the approving device.
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn expired(&self) -> bool {
        now_secs() >= self.offer.expires_at()
    }

    /// Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.offer.expires_at()
    }
}

/// Step 2 on N: decodes the offer, makes this device's key pair and uploads
/// the request (create-only). [`PairingError::AlreadyUsed`] if another
/// device answered first.
pub fn submit_request(offer_text: &str, device_name: &str) -> Result<JoinRequest> {
    let offer = Offer::decode(offer_text)?;
    if now_secs() >= offer.expires_at() {
        return Err(PairingError::Expired.into());
    }
    let (alg, (secret, public)) = (kem::Alg::MlKem768P256, kem::generate());
    let request = PairRequest {
        kem_pub: B64.encode(&public),
        name: pairing::clean_name(device_name).context("give this device a name (1–64 characters)")?,
        alg: alg.name().into(),
    };
    let body = pairing::seal_request(&offer, &request)?;
    let agent = agent(&offer.settings_without_secret());
    match put_url(
        &agent,
        &offer_url(&offer, Method::PutRequest)?,
        Some(("if-none-match", "*")),
        &body,
    ) {
        Ok(true) => {}
        Ok(false) => return Err(PairingError::AlreadyUsed.into()),
        Err(e)
            if e.chain()
                .any(|c| c.downcast_ref::<sync::HttpStatus>().is_some_and(|h| h.status == 403)) =>
        {
            return Err(e.context("the bucket refused the pairing request: the offer expired or is not intact"));
        }
        Err(e) => return Err(e),
    }
    let code = confirmation_code(&offer, &request)?;
    Ok(JoinRequest {
        offer,
        alg,
        secret,
        code,
    })
}

/// Step 5 on N: E's response, once it is there (`None` until then). Only
/// this device's key opens it, and it must point to the offer's bucket and
/// vault. It stays in the bucket until [`finish`] saved the vault.
pub fn poll_response(join: &JoinRequest) -> Result<Option<PairResponse>> {
    if join.expired() {
        return Err(PairingError::Expired.into());
    }
    let agent = agent(&join.offer.settings_without_secret());
    let body = match get_url(&agent, &offer_url(&join.offer, Method::GetResponse)?)? {
        Got::Object(body, _) => body,
        Got::Missing | Got::Forbidden => return Ok(None),
    };
    let answer = pairing::open_response(join.offer.id, join.alg, &join.secret, &body)
        .context("the pairing response can't be opened by this device")?;
    let response = match answer {
        pairing::PairAnswer::Approved(response) => response,
        pairing::PairAnswer::Refused => return Err(PairingError::Refused.into()),
    };
    // The response is only sealed to this device: whoever holds the offer
    // and the bucket key could have written it. Its destination must be the
    // offer's, before its credentials are used for anything.
    let (got, offered) = (&response.sync, &join.offer);
    if (&got.endpoint, &got.region, &got.bucket, &got.prefix, &got.access_key_id)
        != (
            &offered.endpoint,
            &offered.region,
            &offered.bucket,
            &offered.prefix,
            &offered.access_key_id,
        )
        || response.vault_id != offered.vault_id
    {
        bail!("the pairing response points to another bucket or vault than the code; nothing was created");
    }
    Ok(Some(response))
}

/// Polls [`poll_response`] until it arrives or the offer expires.
pub fn await_response(join: &JoinRequest, poll: Duration) -> Result<PairResponse> {
    loop {
        if let Some(r) = poll_response(join)? {
            return Ok(r);
        }
        std::thread::sleep(poll);
    }
}

/// Step 7 on N: fetches the vault, opens it through its wrap and checks it
/// against the offer's anchor (and that N is in its device list), then
/// creates the local vault at `store` with a fresh local key under this
/// device's own master password. Then [`acknowledge`]. No sync: the vault is
/// the verified synced copy.
pub fn finish(
    store: &VaultStore,
    join: &JoinRequest,
    response: &PairResponse,
    password: &str,
    kdf: KdfParams,
) -> Result<Vault> {
    if response.vault_id != join.offer.vault_id {
        bail!("the pairing response names another vault than the offer; nothing was created");
    }
    let bucket = Bucket::new(&response.sync)?;
    let body = match bucket.get(&response.sync.object_key(response.vault_id))? {
        Got::Object(body, _) => body,
        Got::Missing => bail!("the synced vault is not in the bucket"),
        Got::Forbidden => return Err(sync::http_error("GET", 403)),
    };
    let opened = RemoteFile::parse(&body)?.open_as(
        response.vault_id,
        response.device_id,
        join.alg,
        &join.secret,
        join.offer.anchor(),
    )?;
    let vault = store.create_with(|| {
        Ok(Vault::from_remote(
            &opened,
            response.sync.clone(),
            response.device_id,
            &join.secret,
            password,
            kdf,
        )?)
    })?;
    Ok(vault)
}

/// Step 8 on N, once everything on this device is committed (the vault
/// from [`finish`], and anything the caller registers it in): takes the
/// response away, which E reads as "joined". Until then a failure leaves it
/// for a retry until the code expires.
pub fn acknowledge(join: &JoinRequest, response: &PairResponse) -> Result<()> {
    Bucket::new(&response.sync)?.delete(&join.offer.response_object())
}

/// `riegel sync recovery-kit`: adds a device "Recovery kit" whose private
/// key exists only in the returned string (with the vault id and the S3
/// settings, credentials included). As sensitive as the vault.
pub fn create_recovery_kit(store: &VaultStore, key: &VaultKey) -> Result<Zeroizing<String>> {
    let _sync = SyncLock::take(store)?;
    let vault = unlock(store, key)?;
    let config = vault.sync_config().context("sync is not set up")?.clone();
    let (secret, public) = kem::generate();
    let mut device = new_device("Recovery kit", &public, vault.device_id());
    device.kind = Some(riegel_core::KIND_RECOVERY_KIT.into());
    let mut add = |v: &mut Vault| -> Result<()> {
        v.add_device(device.clone());
        Ok(())
    };
    sync::run(store, key, &mut Some(&mut add), &mut || {})?;
    RecoveryKit {
        vault_id: vault.vault_id(),
        device_id: device.id,
        alg: kem::Alg::MlKem768P256,
        secret,
        sync: config,
        vault_name: crate::vaults::name_of(store.path()),
    }
    .encode()
    .map_err(Into::into)
}

/// `riegel sync recover`: opens the synced vault through the kit's wrap,
/// registers a new device key for this device in the same upload and
/// creates the local vault at `store`. The kit stays valid until removed.
pub fn recover(store: &VaultStore, kit: &str, password: &str, kdf: KdfParams, device_name: &str) -> Result<Vault> {
    let kit = RecoveryKit::decode(kit)?;
    let bucket = Bucket::new(&kit.sync)?;
    let object = kit.sync.object_key(kit.vault_id);
    let (secret, public) = kem::generate();
    let me = new_device(device_name, &public, Some(kit.device_id));
    for _ in 0..5 {
        let (body, etag) = match bucket.get(&object)? {
            Got::Object(body, etag) => (body, etag),
            Got::Missing => bail!("the synced vault is not in the bucket"),
            Got::Forbidden => return Err(sync::http_error("GET", 403)),
        };
        let opened =
            RemoteFile::parse(&body)?.open_as(kit.vault_id, kit.device_id, kit.alg, &kit.secret, Anchor::OwnWrap)?;
        let mut vault = Vault::from_remote(&opened, kit.sync.clone(), me.id, &secret, password, kdf.clone())?;
        vault.add_device(me.clone());
        let upload = sync::remote_body(&vault)?;
        if !bucket.put(&object, &upload, Some(&Cond::Matches(etag)))? {
            continue;
        }
        return store.create_with(|| Ok(vault));
    }
    bail!("the synced copy kept changing; try again")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{Problem, remove_device};
    use crate::testing::Device;
    use crate::testing::*;
    use std::sync::{Arc, Mutex};

    const POLL: Duration = Duration::from_millis(50);

    /// N's rebuilt URLs are byte for byte the ones E signed.
    #[test]
    fn the_new_device_rebuilds_exactly_the_signed_urls() {
        let mut config = config_for("https://s3.eu-central-1.amazonaws.com".into());
        config.secret_access_key = "distinctive-S3-secret-4711".into();
        config.prefix = "riegel/".into();
        let mut offer = Offer {
            id: Uuid::new_v4(),
            secret: Zeroizing::new([1; 32]),
            vault_id: Uuid::new_v4(),
            epoch: 1,
            key_hash: [2; 32],
            signed_at: 1_800_000_000,
            expires_in: OFFER_TTL_SECS,
            endpoint: config.endpoint.clone(),
            region: config.region.clone(),
            bucket: config.bucket.clone(),
            prefix: "riegel/".into(),
            access_key_id: config.access_key_id.clone(),
            put_signature: [0; 32],
            get_signature: [0; 32],
        };
        offer.put_signature = signature(&signed_url(&offer, &config, Method::PutRequest).unwrap()).unwrap();
        offer.get_signature = signature(&signed_url(&offer, &config, Method::GetResponse).unwrap()).unwrap();
        let text = offer.encode().unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text.strip_prefix(pairing::OFFER_PREFIX).unwrap())
            .unwrap();
        let secret = config.secret_access_key.as_bytes();
        assert!(
            !raw.windows(secret.len()).any(|w| w == secret),
            "the S3 secret is in the offer"
        );
        let decoded = Offer::decode(&text).unwrap();
        for method in [Method::PutRequest, Method::GetResponse] {
            let signed = signed_url(&offer, &config, method).unwrap();
            assert_eq!(offer_url(&decoded, method).unwrap(), signed.as_str());
        }
        assert!(
            signed_url(&offer, &config, Method::PutRequest)
                .unwrap()
                .as_str()
                .contains("if-none-match")
        );
    }

    #[test]
    fn pairs_end_to_end_and_cleans_up() {
        let Some(config) = s3() else { return };
        let (e, _cleanup) = founder(&config);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let text = offer.text().to_string();
        assert!(text.starts_with("riegel-pair-1."));
        assert!(!text.contains(&config.secret_access_key) && !text.contains("rustfsadmin:"));
        // Nothing yet.
        assert!(fetch_request(&mut offer).unwrap().is_none());
        let join = submit_request(&text, "Phone").unwrap();
        assert_eq!(join.code().len(), 6);
        assert!(poll_response(&join).unwrap().is_none(), "no response before approval");
        assert_eq!(fetch_request(&mut offer).unwrap().unwrap().name, "Phone");
        let device = approve(&e.store, &e.key(), &mut offer, join.code()).unwrap();
        assert!(e.vault().devices().iter().any(|d| d.id == device.id));
        let response = await_response(&join, POLL).unwrap();
        assert_eq!(response.device_id, device.id);
        let n = Device::new();
        finish(&n.store, &join, &response, "pw", fast_kdf()).unwrap();
        // Not "joined" before the new device acknowledges.
        assert_eq!(check_pickup(&mut offer).unwrap(), Pickup::Pending);
        acknowledge(&join, &response).unwrap();
        assert_eq!(await_pickup(&mut offer, POLL).unwrap(), Pickup::Joined);
        assert_eq!(n.names(), ["base"]);
        assert_eq!(n.device_id(), device.id);
        // Both pairing objects are gone.
        let bucket = Bucket::new(&config).unwrap();
        assert!(matches!(
            bucket.get(&offer.offer.request_object()).unwrap(),
            Got::Missing
        ));
        assert!(matches!(
            bucket.get(&offer.offer.response_object()).unwrap(),
            Got::Missing
        ));
        // And they sync both ways.
        n.add("from n");
        n.sync().unwrap();
        e.sync().unwrap();
        assert_eq!(e.names(), ["base", "from n"]);
        // An approved offer is used up.
        assert!(matches!(
            approve(&e.store, &e.key(), &mut offer, join.code())
                .unwrap_err()
                .downcast_ref::<PairingError>(),
            Some(PairingError::Void)
        ));
    }

    #[test]
    fn three_wrong_codes_void_the_offer() {
        let Some(config) = s3() else { return };
        let (e, _cleanup) = founder(&config);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Phone").unwrap();
        fetch_request(&mut offer).unwrap().unwrap();
        let wrong = if join.code() == "000000" { "111111" } else { "000000" };
        for left in [2, 1, 0] {
            let err = approve(&e.store, &e.key(), &mut offer, wrong).unwrap_err();
            assert_eq!(
                err.downcast_ref::<PairingError>(),
                Some(&PairingError::WrongCode { left })
            );
        }
        // Now even the right code is refused, and nothing was added.
        let err = approve(&e.store, &e.key(), &mut offer, join.code()).unwrap_err();
        assert_eq!(err.downcast_ref::<PairingError>(), Some(&PairingError::Void));
        assert_eq!(e.vault().devices().len(), 1);
        let err = poll_response(&join).err().expect("refused");
        assert_eq!(err.downcast_ref::<PairingError>(), Some(&PairingError::Refused));
        offer.cancel();
    }

    #[test]
    fn an_expired_offer_is_refused_by_both_sides_and_the_bucket() {
        let Some(config) = s3() else { return };
        let (e, _cleanup) = founder(&config);
        let mut offer = create_offer_for(&e.store, &e.key(), 1).unwrap();
        std::thread::sleep(Duration::from_millis(2100));
        let err = submit_request(offer.text(), "Phone").err().expect("refused");
        assert_eq!(err.downcast_ref::<PairingError>(), Some(&PairingError::Expired));
        assert_eq!(
            fetch_request(&mut offer).unwrap_err().downcast_ref::<PairingError>(),
            Some(&PairingError::Expired)
        );
        // A device with a wrong clock that tries anyway: the URL itself expired.
        let decoded = Offer::decode(offer.text()).unwrap();
        let url = offer_url(&decoded, Method::PutRequest).unwrap();
        let agent = agent(&decoded.settings_without_secret());
        assert!(put_url(&agent, &url, Some(("if-none-match", "*")), b"x").is_err());
    }

    #[test]
    fn a_second_uploader_is_refused_and_an_offer_holder_gets_nothing_readable() {
        let Some(config) = s3() else { return };
        let (e, _cleanup) = founder(&config);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        // Someone who photographed the code is first.
        let attacker = submit_request(offer.text(), "Phone").unwrap();
        let err = submit_request(offer.text(), "Phone").err().expect("refused");
        assert_eq!(
            err.downcast_ref::<PairingError>(),
            Some(&PairingError::AlreadyUsed),
            "{err:#}"
        );
        // The owner sees a request named like the phone, but the phone shows
        // no code; typing anything else fails, and three tries void it.
        assert_eq!(fetch_request(&mut offer).unwrap().unwrap().name, "Phone");
        for _ in 0..3 {
            let guess = if attacker.code() == "123456" {
                "654321"
            } else {
                "123456"
            };
            assert!(approve(&e.store, &e.key(), &mut offer, guess).is_err());
        }
        // The attacker gets a refusal, nothing else.
        assert!(poll_response(&attacker).is_err());
        assert_eq!(e.vault().devices().len(), 1);
        offer.cancel();

        // With an approved pairing, an offer holder can fetch `.res`, but it
        // opens only with the paired device's key.
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Laptop").unwrap();
        fetch_request(&mut offer).unwrap();
        approve(&e.store, &e.key(), &mut offer, join.code()).unwrap();
        let decoded = Offer::decode(offer.text()).unwrap();
        let agent = agent(&decoded.settings_without_secret());
        let Got::Object(body, _) = get_url(&agent, &offer_url(&decoded, Method::GetResponse).unwrap()).unwrap() else {
            panic!("no response")
        };
        let (eve, _) = kem::generate();
        assert!(pairing::open_response(decoded.id, kem::Alg::MlKem768P256, &eve, &body).is_err());
        assert!(matches!(
            pairing::open_response(decoded.id, join.alg, &join.secret, &body),
            Ok(pairing::PairAnswer::Approved(_))
        ));
        offer.cancel();
    }

    #[test]
    fn recovery_kit_round_trip_and_removal_invalidates_it() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let kit = create_recovery_kit(&a.store, &a.key()).unwrap();
        assert!(kit.starts_with("riegel-recovery-2."));
        let kit_id = a
            .vault()
            .devices()
            .iter()
            .find(|d| d.name == "Recovery kit")
            .unwrap()
            .id;
        a.add("after the kit");
        a.sync().unwrap();

        // All devices lost: a new computer recovers from the kit alone.
        let r = Device::new();
        recover(&r.store, &kit, "pw", fast_kdf(), "New Mac").unwrap();
        assert_eq!(r.names(), ["after the kit", "base"]);
        let me = r.device_id();
        assert_ne!(me, kit_id);
        assert!(r.sync().is_ok());
        a.sync().unwrap();
        assert!(a.vault().devices().iter().any(|d| d.id == me));

        // The kit still works until removed; removing it rotates.
        remove_device(&a.store, &a.key(), kit_id, false).unwrap();
        let again = Device::new();
        let err = recover(&again.store, &kit, "pw", fast_kdf(), "Thief")
            .err()
            .expect("refused");
        assert_eq!(Problem::of(&err), Problem::CannotOpen, "{err:#}");
        assert!(!again.store.exists());
        assert!(r.sync().unwrap().pulled);
    }

    /// A kit made before the post-quantum keys (P-256) still recovers, and
    /// the device it makes has a hybrid key.
    #[test]
    fn a_p256_recovery_kit_still_recovers() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let (secret, public) = kem::generate_with(kem::Alg::P256);
        let mut kit_device = sync::new_device("Recovery kit", &public, a.vault().device_id());
        kit_device.alg = kem::ALG_P256.into();
        kit_device.kind = Some(riegel_core::KIND_RECOVERY_KIT.into());
        let mut add = |v: &mut Vault| -> Result<()> {
            v.add_device(kit_device.clone());
            Ok(())
        };
        sync::run(&a.store, &a.key(), &mut Some(&mut add), &mut || {}).unwrap();
        let kit = RecoveryKit {
            vault_id: a.vault().vault_id(),
            device_id: kit_device.id,
            alg: kem::Alg::P256,
            secret,
            sync: config.clone(),
            vault_name: None,
        }
        .encode()
        .unwrap();

        let r = Device::new();
        recover(&r.store, &kit, "pw", fast_kdf(), "New Mac").unwrap();
        assert_eq!(r.names(), ["base"]);
        let me = r
            .vault()
            .devices()
            .iter()
            .find(|d| d.id == r.device_id())
            .unwrap()
            .clone();
        assert_eq!(me.alg, kem::ALG_MLKEM768_P256);
        assert!(r.sync().is_ok());
    }

    /// A request from a build before the post-quantum keys: the approving
    /// device says to update that device, not to make a new offer.
    #[test]
    fn a_p256_request_says_to_update_the_other_device() {
        let (url, _) = fake_store(|_| false);
        let e = member_for(&url);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let decoded = Offer::decode(offer.text()).unwrap();
        let (_, public) = kem::generate_with(kem::Alg::P256);
        let old = PairRequest {
            kem_pub: B64.encode(public),
            name: "Old laptop".into(),
            alg: kem::ALG_P256.into(),
        };
        let body = pairing::seal_request(&decoded, &old).unwrap();
        Bucket::new(&config_for(url))
            .unwrap()
            .put(&decoded.request_object(), &body, None)
            .unwrap();
        let Err(err) = fetch_request(&mut offer) else {
            panic!("accepted")
        };
        assert!(
            matches!(err.downcast_ref(), Some(riegel_core::Error::OutdatedJoiner)),
            "{err:#}"
        );
    }

    /// Someone with the offer *and* the bucket key (say a removed device that
    /// photographed the QR code) answers in E's place with a vault of its own.
    #[test]
    fn a_forged_response_cannot_hand_the_new_device_another_vault() {
        let (url, _) = fake_store(|_| false);
        let e = member_for(&url);
        let config = config_for(url.clone());
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Phone").unwrap();
        let decoded = Offer::decode(offer.text()).unwrap();
        let bucket = Bucket::new(&config).unwrap();
        let Got::Object(body, _) = bucket.get(&decoded.request_object()).unwrap() else {
            panic!("no request")
        };
        let request = pairing::open_request(&decoded, &body).unwrap();
        let answer = |sync: SyncConfig, vault_id: Uuid, device_id: Uuid| {
            let response = PairResponse {
                sync,
                vault_id,
                vault_name: Some("Personal".into()),
                device_id,
            };
            let body = pairing::seal_response(decoded.id, &request, &response).unwrap();
            bucket.put(&decoded.response_object(), &body, None).unwrap();
        };

        // Another prefix the attacker controls: refused before it is used.
        let mut elsewhere = config.clone();
        elsewhere.prefix = "evil/".into();
        answer(elsewhere, decoded.vault_id, Uuid::new_v4());
        let err = poll_response(&join).err().expect("refused");
        assert!(format!("{err:#}").contains("another bucket"), "{err:#}");

        // The offer's destination, but the vault object replaced by the
        // attacker's own vault with N in it: refused by `finish` (its keys
        // don't chain to the offer's anchor; the core test
        // `a_new_device_trusts_only_its_anchor` pins the anchor check itself).
        let mut evil = Vault::create("x", fast_kdf()).unwrap();
        evil.set_sync_config(Some(config.clone()));
        let (secret, public) = kem::generate();
        evil.begin_sync(new_device("Evil", &public, None), &secret, &riegel_core::new_key());
        let n_id = Uuid::new_v4();
        let mut n_device = new_device("Phone", &[], None);
        n_device.id = n_id;
        n_device.kem_pub = request.kem_pub.clone();
        evil.add_device(n_device);
        evil.rotate_sync(9, &riegel_core::new_key(), &[], 1).unwrap();
        let mut file = evil.to_remote().unwrap();
        file.vault_id = decoded.vault_id;
        bucket
            .put(
                &config.object_key(decoded.vault_id),
                &serde_json::to_vec(&file).unwrap(),
                None,
            )
            .unwrap();
        answer(config.clone(), decoded.vault_id, n_id);
        let response = poll_response(&join).unwrap().expect("an answer");
        let n = Device::new();
        assert!(finish(&n.store, &join, &response, "pw", fast_kdf()).is_err());
        assert!(!n.store.exists(), "nothing created");
        offer.cancel();
    }

    #[test]
    fn devices_added_by_a_removed_device_go_with_it_only_when_asked() {
        let Some(config) = s3() else { return };
        let (a, _cleanup) = founder(&config);
        let r = pair(&a, "Lost phone");
        let x = pair(&r, "Paired by the phone");
        let kit = create_recovery_kit(&r.store, &r.key()).unwrap();
        a.sync().unwrap();
        let r_id = r.device_id();
        assert_eq!(a.vault().added_through(r_id).len(), 2);

        // Alone: X and the kit keep their access.
        crate::sync::remove_device(&a.store, &a.key(), r_id, false).unwrap();
        assert!(x.sync().is_ok());
        let again = Device::new();
        recover(&again.store, &kit, "pw", fast_kdf(), "Still works").unwrap();
        a.sync().unwrap();
        // Together: X, the kit and what came in through the kit lose it.
        let x_id = x.device_id();
        let removed = crate::sync::remove_devices(&a.store, &a.key(), &[x_id], true, false).unwrap();
        assert_eq!(removed.len(), 1);
        let kit_id = a
            .vault()
            .devices()
            .iter()
            .find(|d| d.name == "Recovery kit")
            .unwrap()
            .id;
        let removed = crate::sync::remove_devices(&a.store, &a.key(), &[kit_id], true, false).unwrap();
        assert_eq!(removed.len(), 2, "the kit and the device recovered through it");
        assert_eq!(Problem::of(&x.sync().unwrap_err()), Problem::CannotOpen);
        assert_eq!(Problem::of(&again.sync().unwrap_err()), Problem::CannotOpen);
    }

    fn member_for(url: &str) -> Device {
        let d = Device::new();
        let mut v = d.create();
        let (secret, public) = kem::generate();
        d.store
            .modify(&mut v, |v| {
                v.set_sync_config(Some(config_for(url.into())));
                v.begin_sync(new_device("Mac", &public, None), &secret, &riegel_core::new_key());
                Ok(())
            })
            .unwrap();
        d
    }

    /// The response must point to the offer's bucket and vault; a
    /// substituted one is refused before its credentials are used.
    #[test]
    fn a_response_for_another_bucket_is_refused_before_use() {
        let (url, seen) = fake_store(|_| false);
        let now = now_secs();
        let offer = Offer {
            id: Uuid::new_v4(),
            secret: Zeroizing::new([1; 32]),
            vault_id: Uuid::new_v4(),
            epoch: 1,
            key_hash: [2; 32],
            signed_at: now,
            expires_in: OFFER_TTL_SECS,
            endpoint: url.clone(),
            region: "us-east-1".into(),
            bucket: "riegel".into(),
            prefix: String::new(),
            access_key_id: "k".into(),
            put_signature: [0; 32],
            get_signature: [0; 32],
        };
        let join = submit_request(&offer.encode().unwrap(), "Phone").unwrap();
        let bucket = Bucket::new(&config_for(url.clone())).unwrap();
        let Got::Object(body, _) = bucket.get(&offer.request_object()).unwrap() else {
            panic!()
        };
        let request = pairing::open_request(&offer, &body).unwrap();
        for (what, mut sync, vault_id) in [
            ("bucket", config_for(url.clone()), offer.vault_id),
            ("prefix", config_for(url.clone()), offer.vault_id),
            ("vault", config_for(url.clone()), Uuid::new_v4()),
        ] {
            match what {
                "bucket" => sync.bucket = "elsewhere".into(),
                "prefix" => sync.prefix = "elsewhere/".into(),
                _ => {}
            }
            let response = PairResponse {
                sync,
                vault_id,
                vault_name: None,
                device_id: Uuid::new_v4(),
            };
            let body = pairing::seal_response(offer.id, &request, &response).unwrap();
            bucket.put(&offer.response_object(), &body, None).unwrap();
            let err = poll_response(&join).err().expect("refused");
            assert!(format!("{err:#}").contains("another bucket"), "{what}: {err:#}");
        }
        assert!(!seen.lock().unwrap().iter().any(|m| m == "DELETE"), "nothing used");
    }

    /// N removes the response only after its vault is saved; a failure
    /// before that leaves it for a retry.
    #[test]
    fn the_response_stays_until_the_new_vault_is_saved() {
        let (url, seen) = fake_store(|_| false);
        let e = member_for(&url);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Phone").unwrap();
        fetch_request(&mut offer).unwrap().unwrap();
        approve(&e.store, &e.key(), &mut offer, join.code()).unwrap();
        let response = poll_response(&join).unwrap().unwrap();
        // The vault object disappears: finish fails, nothing deleted.
        let config = config_for(url.clone());
        let bucket = Bucket::new(&config).unwrap();
        let object = config.object_key(e.vault().vault_id());
        let Got::Object(saved, _) = bucket.get(&object).unwrap() else {
            panic!()
        };
        bucket.delete(&object).unwrap();
        let n = Device::new();
        assert!(finish(&n.store, &join, &response, "pw", fast_kdf()).is_err());
        assert!(!n.store.exists());
        let deletes = |s: &Arc<Mutex<Vec<String>>>| s.lock().unwrap().iter().filter(|m| *m == "DELETE").count();
        let before = deletes(&seen);
        // Back again: the retry joins and then takes the response.
        assert!(bucket.put(&object, &saved, None).unwrap());
        let response = poll_response(&join).unwrap().unwrap();
        finish(&n.store, &join, &response, "pw", fast_kdf()).unwrap();
        assert!(n.store.exists());
        assert_eq!(deletes(&seen), before, "taken only on acknowledge");
        acknowledge(&join, &response).unwrap();
        assert_eq!(deletes(&seen), before + 1);
    }

    /// The membership upload went through but writing `.res` failed: the
    /// retry re-delivers the response for the same device id.
    #[test]
    fn a_retried_approval_adds_the_device_once() {
        let fail_res = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let flag = fail_res.clone();
        let (url, _) =
            fake_store(move |path| path.ends_with(".res") && flag.swap(false, std::sync::atomic::Ordering::SeqCst));
        let e = member_for(&url);
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Phone").unwrap();
        fetch_request(&mut offer).unwrap().unwrap();
        assert!(approve(&e.store, &e.key(), &mut offer, join.code()).is_err());
        let first = e.vault().devices().iter().find(|d| d.name == "Phone").unwrap().id;
        let again = approve(&e.store, &e.key(), &mut offer, join.code()).unwrap();
        assert_eq!(again.id, first);
        assert_eq!(e.vault().devices().iter().filter(|d| d.name == "Phone").count(), 1);
        assert_eq!(poll_response(&join).unwrap().unwrap().device_id, first);
    }

    /// Without `s3:ListBucket` a deleted `.res` reads 403: picked up.
    #[test]
    fn a_forbidden_response_after_writing_it_counts_as_picked_up() {
        let (url, _) = fake_store(|_| false);
        let e = member_for(&url);
        // The offer needs a synced vault; then the bucket starts answering 403.
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let (forbidden, _) = fake_s3(|_| "403 Forbidden");
        offer.config.endpoint = forbidden;
        // 403: can't tell. Not "joined", and the response is not deleted.
        assert_eq!(
            await_pickup(&mut offer, Duration::from_millis(10)).unwrap(),
            Pickup::Unconfirmed
        );
    }

    type Log = Arc<Mutex<Vec<(String, String)>>>;
    type Rule = Arc<Mutex<Box<dyn Fn(&str, &str) -> Option<&'static str> + Send>>>;

    /// A path-keyed bucket stand-in that logs (method, path); `rule` can
    /// answer a request with a status of its own (and change meanwhile).
    fn logging_store() -> (String, Log, Rule) {
        let log: Log = Default::default();
        let rule: Rule = Arc::new(Mutex::new(Box::new(|_, _| None)));
        let (l, r) = (log.clone(), rule.clone());
        let mut objects = std::collections::HashMap::<String, Vec<u8>>::new();
        let (url, _) = crate::testing::fake_s3_paths(move |m, path, body| {
            l.lock().unwrap().push((m.to_string(), path.to_string()));
            if let Some(status) = r.lock().unwrap()(m, path) {
                return (status, Vec::new());
            }
            match m {
                "PUT" => {
                    objects.insert(path.to_string(), body);
                    ("200 OK", Vec::new())
                }
                "GET" => match objects.get(path) {
                    Some(b) => ("200 OK", b.clone()),
                    None => ("404 Not Found", Vec::new()),
                },
                _ => {
                    objects.remove(path);
                    ("204 No Content", Vec::new())
                }
            }
        });
        (url, log, rule)
    }

    /// Every DELETE went to `pair/<uuid>.req` or `.res`, nothing else.
    fn only_pairing_objects_deleted(log: &Log) -> usize {
        let deletes: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == "DELETE")
            .map(|(_, p)| p.clone())
            .collect();
        for path in &deletes {
            let name = path.strip_prefix("/riegel/pair/").unwrap_or_else(|| panic!("{path}"));
            let id = name
                .strip_suffix(".req")
                .or_else(|| name.strip_suffix(".res"))
                .unwrap_or_else(|| panic!("{path}"));
            assert!(Uuid::parse_str(id).is_ok(), "{path}");
        }
        deletes.len()
    }

    fn approved(e: &Device) -> PairingOffer {
        let mut offer = create_offer(&e.store, &e.key()).unwrap();
        let join = submit_request(offer.text(), "Phone").unwrap();
        fetch_request(&mut offer).unwrap().unwrap();
        approve(&e.store, &e.key(), &mut offer, join.code()).unwrap();
        offer
    }

    /// The offer now expires `secs` from now (all steps done meanwhile).
    fn expire_in(offer: &mut PairingOffer, secs: u64) {
        offer.offer.signed_at = now_secs() + secs - u64::from(offer.offer.expires_in);
    }

    /// An offer recorded in the vault that expired a minute ago, with both
    /// objects in the bucket.
    fn expired_offer(e: &Device, bucket: &Bucket) -> Uuid {
        let id = Uuid::new_v4();
        e.store
            .modify_with_key(&e.key(), |v| {
                v.add_pending_offer(PendingOffer {
                    id,
                    expires_at: now_secs() - 60,
                    ..Default::default()
                });
                Ok(())
            })
            .unwrap();
        for object in pairing::objects("", id) {
            bucket.put(&object, b"left over", None).unwrap();
        }
        id
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// An approval nobody confirmed taking outlives the dialog until the
    /// code expires, then goes: by the approving process while it lives
    /// (after a cancel, or once "unconfirmed" was seen), else by the next
    /// sync on this device. After the expiry a missing answer is no proof
    /// of pickup.
    #[test]
    fn an_unclaimed_response_is_deleted_after_the_expiry() {
        let (url, log, rule) = logging_store();
        let e = member_for(&url);
        let bucket = Bucket::new(&config_for(url.clone())).unwrap();
        let exists = |o: &str| matches!(bucket.get(o).unwrap(), Got::Object(..));
        // The dialog closes: kept for the new device, then deleted.
        // A look counts as "before the expiry" only if it ended before it,
        // so a slow request never makes this fail.
        let mut closed = approved(&e);
        let res = closed.offer.response_object();
        expire_in(&mut closed, 2);
        closed.cancel();
        let there = exists(&res);
        if now_secs() < closed.expires_at() {
            assert!(there, "still there for the new device");
        }
        wait_until("never deleted after cancel", || !exists(&res));
        assert_eq!(check_pickup(&mut closed).unwrap(), Pickup::Unconfirmed, "not Joined");
        // "Unconfirmed" stays on screen (403), nothing cancelled: still deleted.
        let mut shown = approved(&e);
        let shown_res = format!("/riegel/{}", shown.offer.response_object());
        let forbidden = shown_res.clone();
        *rule.lock().unwrap() = Box::new(move |m, p| (m == "GET" && p == forbidden).then_some("403 Forbidden"));
        expire_in(&mut shown, 2);
        assert_eq!(check_pickup(&mut shown).unwrap(), Pickup::Unconfirmed);
        assert_eq!(check_pickup(&mut shown).unwrap(), Pickup::Unconfirmed);
        let deleted = |path: &str| {
            log.lock()
                .unwrap()
                .iter()
                .filter(|(m, p)| m == "DELETE" && p == path)
                .count()
        };
        let early = deleted(&shown_res);
        if now_secs() < shown.expires_at() {
            assert_eq!(early, 0, "not before the expiry");
        }
        wait_until("never deleted while shown", || deleted(&shown_res) == 1);
        *rule.lock().unwrap() = Box::new(|_, _| None);
        // The process is gone first: a sync before the expiry keeps the
        // objects, one after it deletes both and forgets the offer.
        let gone = approved(&e);
        let (id, req, res) = (gone.offer.id, gone.offer.request_object(), gone.offer.response_object());
        drop(gone);
        bucket.put(&req, b"left over", None).unwrap();
        sync::sync(&e.store, &e.key()).unwrap();
        assert!(exists(&res) && exists(&req), "not before the expiry");
        e.store
            .modify_with_key(&e.key(), |v| {
                v.forget_pending_offers(&[id]);
                v.add_pending_offer(PendingOffer {
                    id,
                    expires_at: 1,
                    ..Default::default()
                });
                Ok(())
            })
            .unwrap();
        sync::sync(&e.store, &e.key()).unwrap();
        assert!(!exists(&res) && !exists(&req));
        assert!(
            !e.vault().pending_offers().iter().any(|o| o.id == id),
            "nothing left to remember"
        );
        only_pairing_objects_deleted(&log);
    }

    /// The cleanup runs when the vault sync fails, tries both objects of an
    /// offer whatever the first one did, keeps the offer until both are
    /// gone, and deletes nothing but pairing objects.
    #[test]
    fn the_cleanup_survives_failures_and_deletes_only_pairing_objects() {
        let (url, log, rule) = logging_store();
        let e = member_for(&url);
        sync::sync(&e.store, &e.key()).unwrap();
        let bucket = Bucket::new(&config_for(url.clone())).unwrap();
        let id = expired_offer(&e, &bucket);
        let [req, res] = pairing::objects("/riegel/", id);
        // The vault object can't be read and the request can't be deleted.
        let failing = req.clone();
        *rule.lock().unwrap() = Box::new(move |m, p| match m {
            "GET" if p.ends_with(".json") => Some("500 Internal Server Error"),
            "DELETE" if p == failing => Some("500 Internal Server Error"),
            _ => None,
        });
        let before = log.lock().unwrap().len();
        assert!(sync::sync(&e.store, &e.key()).is_err(), "the sync's own result");
        let tried: Vec<String> = log.lock().unwrap()[before..]
            .iter()
            .filter(|(m, _)| m == "DELETE")
            .map(|(_, p)| p.clone())
            .collect();
        assert_eq!(tried, [req, res], "both tried");
        assert_eq!(e.vault().pending_offers().len(), 1, "kept: one delete failed");
        *rule.lock().unwrap() = Box::new(|_, _| None);
        sync::sync(&e.store, &e.key()).unwrap();
        assert!(e.vault().pending_offers().is_empty());
        // The request is not deleted twice: its delete was remembered.
        assert_eq!(only_pairing_objects_deleted(&log), 3);
    }

    /// An unreachable server ends the cleanup at the first request; every
    /// offer stays pending, and it takes no longer than one timeout.
    #[test]
    fn the_cleanup_stops_when_the_server_is_unreachable() {
        let (url, log, _) = logging_store();
        let e = member_for(&url);
        sync::sync(&e.store, &e.key()).unwrap();
        let bucket = Bucket::new(&config_for(url.clone())).unwrap();
        expired_offer(&e, &bucket);
        expired_offer(&e, &bucket);
        // A server that takes each connection and closes it unanswered.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = format!("http://{}", listener.local_addr().unwrap());
        let tries = Arc::new(Mutex::new(0));
        let counted = tries.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                *counted.lock().unwrap() += 1;
                drop(stream);
            }
        });
        let config = config_for(dead);
        let pending = e.vault().pending_offers().to_vec();
        let started = std::time::Instant::now();
        clean_up_expired(&e.store, &e.key(), &config, &pending);
        assert!(started.elapsed() < sync::TIMEOUT + Duration::from_secs(1));
        assert_eq!(*tries.lock().unwrap(), 1, "stopped at the first failure");
        assert_eq!(e.vault().pending_offers().len(), 2, "all still pending");
        assert_eq!(only_pairing_objects_deleted(&log), 0);
    }

    /// Two expired offers whose objects are put in the bucket.
    fn two_expired(e: &Device, url: &str) -> [Uuid; 2] {
        let bucket = Bucket::new(&config_for(url.into())).unwrap();
        [expired_offer(e, &bucket), expired_offer(e, &bucket)]
    }

    fn pending_ids(e: &Device) -> Vec<Uuid> {
        e.vault().pending_offers().iter().map(|o| o.id).collect()
    }

    /// A slow DELETE and then a stalled one: the cleanup ends with its
    /// budget (each request gets only the time left), keeping the offer.
    #[test]
    fn the_cleanup_keeps_to_its_budget() {
        let (url, _, rule) = logging_store();
        let e = member_for(&url);
        sync::sync(&e.store, &e.key()).unwrap();
        let [first, _] = two_expired(&e, &url);
        let [req, res] = pairing::objects("/riegel/", first);
        *rule.lock().unwrap() = Box::new(move |m, p| {
            if m == "DELETE" && p == req {
                std::thread::sleep(Duration::from_millis(600));
            } else if m == "DELETE" && p == res {
                std::thread::sleep(Duration::from_secs(2));
            }
            None
        });
        let config = config_for(url.clone());
        let pending = e.vault().pending_offers().to_vec();
        let started = std::time::Instant::now();
        clean_up_within(&e.store, &e.key(), &config, &pending, Duration::from_secs(1));
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1400), "{took:?}");
        assert_eq!(pending_ids(&e).len(), 2, "nothing finished");
    }

    /// An offer whose cleanup never finishes does not keep the others from
    /// theirs: tried and unfinished goes behind the untried ones.
    #[test]
    fn a_stuck_offer_does_not_starve_the_others() {
        let (url, _, rule) = logging_store();
        let e = member_for(&url);
        sync::sync(&e.store, &e.key()).unwrap();
        let [stuck, other] = two_expired(&e, &url);
        let [req, _] = pairing::objects("/riegel/", stuck);
        *rule.lock().unwrap() = Box::new(move |m, p| {
            if m == "DELETE" && p == req {
                std::thread::sleep(Duration::from_millis(700));
            }
            None
        });
        let config = config_for(url.clone());
        let budget = Duration::from_millis(400);
        clean_up_within(&e.store, &e.key(), &config, e.vault().pending_offers(), budget);
        assert_eq!(pending_ids(&e), [other, stuck], "tried goes behind");
        // Let the fake server finish the stalled request first.
        std::thread::sleep(Duration::from_millis(500));
        clean_up_within(&e.store, &e.key(), &config, e.vault().pending_offers(), budget);
        assert_eq!(pending_ids(&e), [stuck], "the other one had its turn");
    }

    /// A deleted object is remembered: the next cleanup only tries the one
    /// still there. And a cleanup that changes nothing writes nothing.
    #[test]
    fn the_cleanup_remembers_progress_and_writes_only_changes() {
        let (url, log, rule) = logging_store();
        let e = member_for(&url);
        sync::sync(&e.store, &e.key()).unwrap();
        let bucket = Bucket::new(&config_for(url.clone())).unwrap();
        let id = expired_offer(&e, &bucket);
        let [_, res] = pairing::objects("/riegel/", id);
        let refused = res.clone();
        *rule.lock().unwrap() =
            Box::new(move |m, p| (m == "DELETE" && p == refused).then_some("500 Internal Server Error"));
        let config = config_for(url.clone());
        let budget = Duration::from_secs(5);
        clean_up_within(&e.store, &e.key(), &config, e.vault().pending_offers(), budget);
        assert_eq!(e.vault().pending_offers()[0].deleted, [true, false]);
        // Only one offer, still unfinished: nothing to record, no write.
        let file = std::fs::read(e.store.path()).unwrap();
        let before = log.lock().unwrap().len();
        clean_up_within(&e.store, &e.key(), &config, e.vault().pending_offers(), budget);
        let tried: Vec<String> = log.lock().unwrap()[before..].iter().map(|(_, p)| p.clone()).collect();
        assert_eq!(tried, [res], "the request is not deleted again");
        assert_eq!(std::fs::read(e.store.path()).unwrap(), file, "no vault write");
        *rule.lock().unwrap() = Box::new(|_, _| None);
        clean_up_within(&e.store, &e.key(), &config, e.vault().pending_offers(), budget);
        assert!(e.vault().pending_offers().is_empty());
    }
}
