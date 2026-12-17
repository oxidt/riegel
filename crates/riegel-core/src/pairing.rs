//! The messages of pairing (an existing device E approves a new device N,
//! the bucket being the only meeting point) and the recovery kit. The steps
//! and the S3 transport live in `riegel-platform`; see
//! `docs/sync-protocol.md` for the flow.

use base64::{Engine, engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::kem::{self, Alg, KemSecret};
use crate::{Error, Result, SyncConfig};

pub const OFFER_PREFIX: &str = "riegel-pair-1.";
/// Recovery kits made now: the JSON names the key's `alg`.
pub const KIT_PREFIX: &str = "riegel-recovery-2.";
/// Recovery kits from before the post-quantum keys: always P-256.
const KIT_PREFIX_V1: &str = "riegel-recovery-1.";
/// What every recovery kit starts with, whatever its version.
pub const KIT_FAMILY: &str = "riegel-recovery-";
/// How long an offer (and its pre-signed URLs) is valid.
pub const OFFER_TTL_SECS: u32 = 600;
/// Typed codes before an offer is void.
pub const CODE_ATTEMPTS: u32 = 3;
const OFFER_FORMAT: u8 = 1;
const REQUEST_LABEL: &[u8] = b"riegel pair request v1";
const CODE_LABEL: &[u8] = b"riegel pair code v1";
const RESPONSE_LABEL: &[u8] = b"riegel pair response v1";
/// Longest device name accepted from a request.
pub const MAX_DEVICE_NAME: usize = 64;

/// What the pairing QR code / text carries: a one-time secret, a rendezvous
/// id, the parts of two pre-signed S3 URLs (create-only PUT of the request,
/// GET of the response), valid for [`OFFER_TTL_SECS`], and the vault's trust
/// anchor (its id, E's epoch and the SHA-256 of that epoch's sync key). No
/// vault key and no S3 secret.
#[derive(Clone)]
pub struct Offer {
    pub id: Uuid,
    pub secret: Zeroizing<[u8; 32]>,
    pub vault_id: Uuid,
    pub epoch: u64,
    pub key_hash: [u8; 32],
    /// When the URLs were signed (unix seconds); they expire `expires_in` later.
    pub signed_at: u64,
    pub expires_in: u32,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub access_key_id: String,
    /// SigV4 signatures of the PUT `.req` (with `If-None-Match: *` signed)
    /// and the GET `.res` URL.
    pub put_signature: [u8; 32],
    pub get_signature: [u8; 32],
}

/// The request and response objects of offer `id` under `prefix`: the
/// only objects pairing ever writes or deletes.
pub fn objects(prefix: &str, id: Uuid) -> [String; 2] {
    [format!("{prefix}pair/{id}.req"), format!("{prefix}pair/{id}.res")]
}

impl Offer {
    /// Unix seconds after which the offer is void.
    pub fn expires_at(&self) -> u64 {
        self.signed_at + u64::from(self.expires_in)
    }

    pub fn request_object(&self) -> String {
        objects(&self.prefix, self.id)[0].clone()
    }

    pub fn response_object(&self) -> String {
        objects(&self.prefix, self.id)[1].clone()
    }

    /// `riegel-pair-1.` + base64url of a compact binary form.
    pub fn encode(&self) -> Result<Zeroizing<String>> {
        let mut bin = Zeroizing::new(Vec::with_capacity(512));
        bin.push(OFFER_FORMAT);
        bin.extend_from_slice(self.id.as_bytes());
        bin.extend_from_slice(&*self.secret);
        bin.extend_from_slice(self.vault_id.as_bytes());
        bin.extend_from_slice(&self.epoch.to_be_bytes());
        bin.extend_from_slice(&self.key_hash);
        bin.extend_from_slice(&self.signed_at.to_be_bytes());
        bin.extend_from_slice(&self.expires_in.to_be_bytes());
        bin.extend_from_slice(&self.put_signature);
        bin.extend_from_slice(&self.get_signature);
        for s in [
            &self.endpoint,
            &self.region,
            &self.bucket,
            &self.prefix,
            &self.access_key_id,
        ] {
            let len = u16::try_from(s.len()).map_err(|_| Error::SyncConfig("a sync setting is too long to pair"))?;
            bin.extend_from_slice(&len.to_be_bytes());
            bin.extend_from_slice(s.as_bytes());
        }
        let mut out = Zeroizing::new(String::with_capacity(OFFER_PREFIX.len() + bin.len().div_ceil(3) * 4));
        out.push_str(OFFER_PREFIX);
        B64URL.encode_string(&*bin, &mut out);
        Ok(out)
    }

    /// Never echoes the input in its error. Checks the endpoint like
    /// [`SyncConfig::validate`]; not whether it expired (the caller's clock).
    pub fn decode(text: &str) -> Result<Self> {
        let body = text.trim().strip_prefix(OFFER_PREFIX).ok_or(Error::JoinString)?;
        let bin = Zeroizing::new(B64URL.decode(body).map_err(|_| Error::JoinString)?);
        let mut r = Reader(&bin);
        if r.take(1)? != [OFFER_FORMAT] {
            return Err(Error::JoinString);
        }
        let id = Uuid::from_slice(r.take(16)?).map_err(|_| Error::JoinString)?;
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(r.take(32)?);
        let vault_id = Uuid::from_slice(r.take(16)?).map_err(|_| Error::JoinString)?;
        let epoch = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
        let key_hash = r.take(32)?.try_into().expect("32 bytes");
        let signed_at = u64::from_be_bytes(r.take(8)?.try_into().expect("8 bytes"));
        let expires_in = u32::from_be_bytes(r.take(4)?.try_into().expect("4 bytes"));
        let put_signature = r.take(32)?.try_into().expect("32 bytes");
        let get_signature = r.take(32)?.try_into().expect("32 bytes");
        let mut strings = Vec::new();
        for _ in 0..5 {
            let len = u16::from_be_bytes(r.take(2)?.try_into().expect("2 bytes"));
            let s = std::str::from_utf8(r.take(len.into())?).map_err(|_| Error::JoinString)?;
            strings.push(s.to_owned());
        }
        if !r.0.is_empty() || expires_in > OFFER_TTL_SECS {
            return Err(Error::JoinString);
        }
        let [endpoint, region, bucket, prefix, access_key_id] = strings.try_into().expect("five strings");
        let offer = Self {
            id,
            secret,
            vault_id,
            epoch,
            key_hash,
            signed_at,
            expires_in,
            endpoint,
            region,
            bucket,
            prefix,
            access_key_id,
            put_signature,
            get_signature,
        };
        offer.settings_without_secret().validate()?;
        Ok(offer)
    }

    /// What N trusts the synced copy through: E's epoch and key hash when
    /// the offer was made (not the response, which anyone holding the offer
    /// and the bucket key could write).
    pub fn anchor(&self) -> crate::Anchor {
        crate::Anchor::KeyHash {
            epoch: self.epoch,
            hash: self.key_hash,
        }
    }

    /// The offer's bucket settings with an empty secret (for validation and
    /// URL building).
    pub fn settings_without_secret(&self) -> SyncConfig {
        SyncConfig {
            endpoint: self.endpoint.clone(),
            region: self.region.clone(),
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
            access_key_id: self.access_key_id.clone(),
            secret_access_key: String::new(),
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        if self.0.len() < n {
            return Err(Error::JoinString);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
}

/// N's request, encrypted under a key derived from the offer's secret.
#[derive(Clone, Serialize, Deserialize)]
pub struct PairRequest {
    /// base64 public key.
    pub kem_pub: String,
    pub name: String,
    pub alg: String,
}

fn request_aad(id: Uuid) -> Vec<u8> {
    [REQUEST_LABEL, id.as_bytes()].concat()
}

/// The body N uploads to `.req`.
pub fn seal_request(offer: &Offer, request: &PairRequest) -> Result<Vec<u8>> {
    let key = kem::derive(&*offer.secret, REQUEST_LABEL);
    let json = Zeroizing::new(serde_json::to_string(request)?);
    Ok(crypto::encryption::encrypt_secret_with_aad(&json, &key, &request_aad(offer.id))?.into_bytes())
}

/// What E reads from `.req`: authenticated under the offer's secret, a
/// valid MLKEM768-P256 public key, a usable name. A P-256 key comes from a
/// build before the post-quantum keys: [`Error::OutdatedJoiner`], so no new
/// P-256 device ever joins.
pub fn open_request(offer: &Offer, body: &[u8]) -> Result<PairRequest> {
    let key = kem::derive(&*offer.secret, REQUEST_LABEL);
    let text = std::str::from_utf8(body).map_err(|_| Error::Malformed)?;
    let json = Zeroizing::new(
        crypto::encryption::decrypt_secret_with_aad(text, &key, &request_aad(offer.id))
            .map_err(|_| Error::Malformed)?,
    );
    let mut request: PairRequest = serde_json::from_str(&json).map_err(|_| Error::Malformed)?;
    request.name = clean_name(&request.name).ok_or(Error::Malformed)?;
    match Alg::from_name(&request.alg) {
        Some(Alg::MlKem768P256) if valid_public_key(Alg::MlKem768P256, &request.kem_pub) => Ok(request),
        Some(Alg::P256) => Err(Error::OutdatedJoiner),
        // A key from a newer build: updating this one helps.
        None => Err(Error::UnsupportedDevice(request.name.clone())),
        _ => Err(Error::Malformed),
    }
}

/// Trimmed, without control characters, 1–64 characters.
pub fn clean_name(name: &str) -> Option<String> {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    (!name.is_empty() && name.chars().count() <= MAX_DEVICE_NAME).then_some(name)
}

fn valid_public_key(alg: Alg, b64: &str) -> bool {
    // The right length and, for the curve part, a point on it: sealing to it works.
    B64.decode(b64)
        .ok()
        .is_some_and(|pk| kem::seal(alg, &pk, b"check", b"", b"").is_ok())
}

/// The KEM of the key in `request` (checked by [`open_request`]).
fn request_alg(request: &PairRequest) -> Result<Alg> {
    Alg::from_name(&request.alg).ok_or(Error::Malformed)
}

/// The 6-digit confirmation code N shows and the user types on E: HKDF of
/// the offer's secret over the transcript (offer id, N's public key, N's
/// name), first 8 bytes mod 10⁶.
pub fn confirmation_code(offer: &Offer, request: &PairRequest) -> Result<String> {
    let public = B64.decode(&request.kem_pub).map_err(|_| Error::Malformed)?;
    let mut info = CODE_LABEL.to_vec();
    info.extend_from_slice(offer.id.as_bytes());
    for part in [public.as_slice(), request.name.as_bytes()] {
        info.extend_from_slice(&(part.len() as u16).to_be_bytes());
        info.extend_from_slice(part);
    }
    let okm = kem::derive(&*offer.secret, &info);
    let n = u64::from_be_bytes(okm[..8].try_into().expect("8 bytes")) % 1_000_000;
    Ok(format!("{n:06}"))
}

/// Compares a typed code with the expected one in constant time, ignoring
/// spaces and dashes.
pub fn code_matches(expected: &str, typed: &str) -> bool {
    let typed: String = typed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    typed.len() == expected.len() && bool::from(typed.as_bytes().ct_eq(expected.as_bytes()))
}

/// E's answer, HPKE-sealed to N's public key. N checks the vault it points
/// to against the offer's anchor ([`Offer::anchor`]), not against anything here.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PairResponse {
    pub sync: SyncConfig,
    #[zeroize(skip)]
    pub vault_id: Uuid,
    pub vault_name: Option<String>,
    #[zeroize(skip)]
    pub device_id: Uuid,
}

fn response_info(id: Uuid) -> Vec<u8> {
    [RESPONSE_LABEL, id.as_bytes()].concat()
}

pub fn seal_response(offer_id: Uuid, request: &PairRequest, response: &PairResponse) -> Result<Vec<u8>> {
    let public = B64.decode(&request.kem_pub).map_err(|_| Error::Malformed)?;
    let json = Zeroizing::new(serde_json::to_vec(response)?);
    kem::seal(request_alg(request)?, &public, &response_info(offer_id), &[], &json)
}

/// What N finds in `.res`.
pub enum PairAnswer {
    Approved(PairResponse),
    /// E refused the request (rejected, or three wrong codes).
    Refused,
}

#[derive(Serialize, Deserialize)]
struct Refusal {
    refused: bool,
}

/// E's "no", sealed to N like an approval. Proves nothing about E (anyone
/// holding the offer could write one); at worst it ends N's wait early.
pub fn seal_refusal(offer_id: Uuid, request: &PairRequest) -> Result<Vec<u8>> {
    let public = B64.decode(&request.kem_pub).map_err(|_| Error::Malformed)?;
    kem::seal(
        request_alg(request)?,
        &public,
        &response_info(offer_id),
        &[],
        &serde_json::to_vec(&Refusal { refused: true })?,
    )
}

/// What N reads from `.res`, with its own key (`alg`, `secret`).
pub fn open_response(offer_id: Uuid, alg: Alg, secret: &KemSecret, body: &[u8]) -> Result<PairAnswer> {
    let json = kem::open(alg, &**secret, &response_info(offer_id), &[], body)?;
    if let Ok(response) = serde_json::from_slice::<PairResponse>(&json) {
        response.sync.validate()?;
        return Ok(PairAnswer::Approved(response));
    }
    match serde_json::from_slice::<Refusal>(&json) {
        Ok(Refusal { refused: true }) => Ok(PairAnswer::Refused),
        _ => Err(Error::Malformed),
    }
}

/// A recovery kit: a device of the vault whose private key is only in this
/// string, plus what is needed to reach the bucket. As sensitive as the vault.
pub struct RecoveryKit {
    pub vault_id: Uuid,
    pub device_id: Uuid,
    pub alg: Alg,
    pub secret: KemSecret,
    pub sync: SyncConfig,
    pub vault_name: Option<String>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct KitJson {
    #[zeroize(skip)]
    vault_id: Uuid,
    #[zeroize(skip)]
    device_id: Uuid,
    /// Version 2 only (a version 1 kit is P-256).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alg: Option<String>,
    secret: String,
    sync: SyncConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

impl RecoveryKit {
    pub fn encode(&self) -> Result<Zeroizing<String>> {
        let json = KitJson {
            vault_id: self.vault_id,
            device_id: self.device_id,
            alg: Some(self.alg.name().into()),
            secret: B64.encode(*self.secret),
            sync: self.sync.clone(),
            name: self.vault_name.clone(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&json)?);
        let mut out = Zeroizing::new(String::with_capacity(KIT_PREFIX.len() + bytes.len().div_ceil(3) * 4));
        out.push_str(KIT_PREFIX);
        B64URL.encode_string(&*bytes, &mut out);
        Ok(out)
    }

    /// Never echoes the input in its error.
    pub fn decode(text: &str) -> Result<Self> {
        let compact: Zeroizing<String> = Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect());
        let (body, v1) = match compact.strip_prefix(KIT_PREFIX) {
            Some(body) => (body, false),
            None => (compact.strip_prefix(KIT_PREFIX_V1).ok_or(Error::JoinString)?, true),
        };
        let bytes = Zeroizing::new(B64URL.decode(body).map_err(|_| Error::JoinString)?);
        let json: KitJson = serde_json::from_slice(&bytes).map_err(|_| Error::JoinString)?;
        json.sync.validate()?;
        let alg = match (v1, json.alg.as_deref()) {
            (true, None) => Alg::P256,
            // A kit from a newer build: updating helps.
            (false, Some(name)) => {
                Alg::from_name(name).ok_or_else(|| Error::UnsupportedDevice("recovery kit".into()))?
            }
            _ => return Err(Error::JoinString),
        };
        let raw = Zeroizing::new(B64.decode(&json.secret).map_err(|_| Error::JoinString)?);
        let mut secret = Zeroizing::new([0u8; 32]);
        if raw.len() != 32 || kem::public_key(alg, &raw).is_none() {
            return Err(Error::JoinString);
        }
        secret.copy_from_slice(&raw);
        Ok(Self {
            vault_id: json.vault_id,
            device_id: json.device_id,
            alg,
            secret,
            sync: json.sync.clone(),
            vault_name: json.name.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(endpoint: &str, prefix: &str, key_id: &str) -> Offer {
        Offer {
            id: Uuid::new_v4(),
            secret: Zeroizing::new([7; 32]),
            vault_id: Uuid::new_v4(),
            epoch: 3,
            key_hash: [9; 32],
            signed_at: 1_800_000_000,
            expires_in: OFFER_TTL_SECS,
            endpoint: endpoint.into(),
            region: "eu-central-1".into(),
            bucket: "my-bucket".into(),
            prefix: prefix.into(),
            access_key_id: key_id.into(),
            put_signature: [1; 32],
            get_signature: [2; 32],
        }
    }

    fn request() -> (KemSecret, PairRequest) {
        let (sk, pk) = kem::generate();
        (
            sk,
            PairRequest {
                kem_pub: B64.encode(pk),
                name: "Laptop".into(),
                alg: kem::ALG_MLKEM768_P256.into(),
            },
        )
    }

    #[test]
    fn offer_round_trips_and_carries_no_secret_setting() {
        let o = offer(
            "https://s3.eu-central-1.amazonaws.com",
            "riegel/",
            "AKIAIOSFODNN7EXAMPLE",
        );
        let text = o.encode().unwrap();
        assert!(text.starts_with(OFFER_PREFIX));
        eprintln!("typical offer: {} characters", text.len());
        let back = Offer::decode(&format!("  {}\n", *text)).unwrap();
        assert_eq!(
            (back.id, *back.secret, back.expires_at()),
            (o.id, *o.secret, o.expires_at())
        );
        assert_eq!(back.request_object(), format!("riegel/pair/{}.req", o.id));
        assert_eq!(back.settings_without_secret().secret_access_key, "");
    }

    #[test]
    fn garbage_offers_fail_cleanly() {
        let o = offer("https://s3.example.com", "", "k").encode().unwrap();
        let mut long = offer("https://s3.example.com", "", "k");
        long.expires_in = 86_400;
        let long = long.encode().unwrap();
        let http = offer("http://s3.example.com", "", "k").encode().unwrap();
        for bad in [
            "",
            "riegel-pair-1.",
            "riegel-pair-1.secret-ish-input",
            &o[..o.len() - 4],
            &long,
        ] {
            let Err(e) = Offer::decode(bad) else { panic!("accepted") };
            assert!(matches!(e, Error::JoinString), "{e}");
            assert!(!e.to_string().contains("secret-ish"));
        }
        assert!(matches!(Offer::decode(&http), Err(Error::SyncConfig(_))));
    }

    #[test]
    fn request_needs_the_offer_secret_and_code_binds_key_and_name() {
        let o = offer("https://s3.example.com", "", "k");
        let (_, req) = request();
        let body = seal_request(&o, &req).unwrap();
        let opened = open_request(&o, &body).unwrap();
        assert_eq!(opened.name, "Laptop");
        // Another offer (another secret or id) can't read or forge it.
        let mut other = o.clone();
        other.secret = Zeroizing::new([8; 32]);
        assert!(open_request(&other, &body).is_err());
        let mut other = o.clone();
        other.id = Uuid::new_v4();
        assert!(open_request(&other, &body).is_err());

        let code = confirmation_code(&o, &req).unwrap();
        assert_eq!(code.len(), 6);
        assert!(code_matches(&code, &format!("{} {}", &code[..3], &code[3..])));
        assert!(!code_matches(&code, "12345"));
        let (_, other_key) = request();
        let mut renamed = req.clone();
        renamed.name = "Laptop 2".into();
        // Different key or name: a different code (with overwhelming probability).
        assert_ne!(confirmation_code(&o, &other_key).unwrap(), code);
        assert_ne!(confirmation_code(&o, &renamed).unwrap(), code);
    }

    #[test]
    fn response_opens_only_for_the_requesting_key() {
        let o = offer("https://s3.example.com", "", "k");
        let (sk, req) = request();
        let response = PairResponse {
            sync: o.settings_without_secret(),
            vault_id: Uuid::new_v4(),
            vault_name: Some("Personal".into()),
            device_id: Uuid::new_v4(),
        };
        let body = seal_response(o.id, &req, &response).unwrap();
        let PairAnswer::Approved(back) = open_response(o.id, Alg::MlKem768P256, &sk, &body).unwrap() else {
            panic!("not an approval")
        };
        assert_eq!((back.vault_id, back.device_id), (response.vault_id, response.device_id));
        let (other, _) = request();
        assert!(open_response(o.id, Alg::MlKem768P256, &other, &body).is_err());
        assert!(open_response(Uuid::new_v4(), Alg::MlKem768P256, &sk, &body).is_err());
        let refusal = seal_refusal(o.id, &req).unwrap();
        assert!(matches!(
            open_response(o.id, Alg::MlKem768P256, &sk, &refusal).unwrap(),
            PairAnswer::Refused
        ));
        assert!(open_response(o.id, Alg::MlKem768P256, &other, &refusal).is_err());
    }

    #[test]
    fn kit_round_trips() {
        let (sk, _) = kem::generate();
        let kit = RecoveryKit {
            vault_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
            alg: Alg::MlKem768P256,
            secret: sk,
            sync: offer("https://s3.example.com", "p/", "k").settings_without_secret(),
            vault_name: None,
        };
        let text = kit.encode().unwrap();
        // Line breaks from a printout are ignored.
        let wrapped: String = text
            .chars()
            .collect::<Vec<_>>()
            .chunks(40)
            .map(|c| c.iter().collect::<String>() + "\n")
            .collect();
        let back = RecoveryKit::decode(&wrapped).unwrap();
        assert!(text.starts_with("riegel-recovery-2."));
        assert_eq!(
            (*back.secret, back.device_id, back.alg),
            (*kit.secret, kit.device_id, Alg::MlKem768P256)
        );
        assert!(matches!(
            RecoveryKit::decode("riegel-recovery-1.xx"),
            Err(Error::JoinString)
        ));
    }

    /// A kit as a build before the post-quantum keys wrote it.
    fn v1_kit(alg: Option<&str>) -> String {
        let (sk, _) = kem::generate_with(Alg::P256);
        let json = serde_json::json!({
            "vault_id": Uuid::new_v4(),
            "device_id": Uuid::new_v4(),
            "alg": alg,
            "secret": B64.encode(*sk),
            "sync": offer("https://s3.example.com", "p/", "k").settings_without_secret(),
        });
        let mut json = json;
        if alg.is_none() {
            json.as_object_mut().unwrap().remove("alg");
        }
        format!("riegel-recovery-1.{}", B64URL.encode(json.to_string()))
    }

    #[test]
    fn a_version_1_kit_is_p256_and_only_version_2_names_its_alg() {
        assert_eq!(RecoveryKit::decode(&v1_kit(None)).unwrap().alg, Alg::P256);
        // A version 1 kit naming an alg is not one any build wrote.
        assert!(RecoveryKit::decode(&v1_kit(Some(kem::ALG_P256))).is_err());
        // A version 2 kit must name a known one.
        let v2 = |alg: Option<&str>| {
            let mut kit = RecoveryKit {
                vault_id: Uuid::new_v4(),
                device_id: Uuid::new_v4(),
                alg: Alg::MlKem768P256,
                secret: kem::generate().0,
                sync: offer("https://s3.example.com", "p/", "k").settings_without_secret(),
                vault_name: None,
            }
            .encode()
            .unwrap()
            .to_string();
            let body = B64URL.decode(&kit[KIT_PREFIX.len()..]).unwrap();
            let mut json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            match alg {
                Some(a) => json["alg"] = a.into(),
                None => drop(json.as_object_mut().unwrap().remove("alg")),
            }
            kit = format!("{KIT_PREFIX}{}", B64URL.encode(json.to_string()));
            RecoveryKit::decode(&kit)
        };
        assert!(v2(Some(kem::ALG_MLKEM768_P256)).is_ok());
        assert!(v2(None).is_err());
        assert!(matches!(v2(Some("hpke-unknown")), Err(Error::UnsupportedDevice(_))));
    }

    #[test]
    fn a_p256_join_request_is_refused_as_outdated() {
        let o = offer("https://s3.example.com", "", "k");
        let (_, pk) = kem::generate_with(Alg::P256);
        let old = PairRequest {
            kem_pub: B64.encode(pk),
            name: "Old laptop".into(),
            alg: kem::ALG_P256.into(),
        };
        let body = seal_request(&o, &old).unwrap();
        assert!(matches!(open_request(&o, &body), Err(Error::OutdatedJoiner)));
        let mut newer = old.clone();
        newer.alg = "hpke-newer".into();
        let body = seal_request(&o, &newer).unwrap();
        assert!(matches!(open_request(&o, &body), Err(Error::UnsupportedDevice(_))));
        // A hybrid name with a P-256 key (or any other mismatch) is malformed.
        let mut mixed = old.clone();
        mixed.alg = kem::ALG_MLKEM768_P256.into();
        let body = seal_request(&o, &mixed).unwrap();
        assert!(matches!(open_request(&o, &body), Err(Error::Malformed)));
    }
}
