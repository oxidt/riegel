//! Passkeys (WebAuthn credentials) stored in an entry's `passkey` field:
//! the stored form, registration and assertion responses, and which sites
//! may use one. Pure functions, no IO.
//!
//! ES256 and ML-DSA-44/65/87 (RFC 9964, post-quantum): a site gets the first
//! of its algorithms Riegel supports, ES256 when it names none. Attestation
//! "none", signature counter always 0, and backup eligible and backed up
//! (BE, BS) always: the key syncs like every field.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// COSE algorithm ES256 (ECDSA P-256 with SHA-256).
pub const ES256: i64 = -7;

/// A passkey's signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Es256,
    /// ML-DSA-44, -65 and -87 (FIPS 204), COSE ids from RFC 9964.
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Algorithm {
    pub fn cose(self) -> i64 {
        match self {
            Self::Es256 => ES256,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    fn from_cose(id: i64) -> Option<Self> {
        [Self::Es256, Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|a| a.cose() == id)
    }

    /// What to create for a site that accepts `requested` (its COSE ids, in
    /// its order of preference): the first one Riegel supports, or ES256
    /// when the list is empty (the WebAuthn default includes it). `None`:
    /// none of them.
    pub fn choose(requested: &[i64]) -> Option<Self> {
        if requested.is_empty() {
            return Some(Self::Es256);
        }
        requested.iter().find_map(|&id| Self::from_cose(id))
    }
}

/// Identifies Riegel as the authenticator in registrations
/// (7fb79cb4-1c3e-4231-9102-406855dd4a71).
pub const RIEGEL_AAGUID: [u8; 16] = [
    0x7f, 0xb7, 0x9c, 0xb4, 0x1c, 0x3e, 0x42, 0x31, 0x91, 0x02, 0x40, 0x68, 0x55, 0xdd, 0x4a, 0x71,
];

/// The stored form's versions: 1 is ES256 (a PKCS#8 key, no `alg`), 2 names
/// its `alg` (ML-DSA: the 32-byte seed). ES256 passkeys stay version 1, so
/// builds before ML-DSA keep using them; they show a version 2 one as "from
/// a newer version".
const VERSION_ES256: u32 = 1;
const VERSION_ALG: u32 = 2;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// One passkey. The private key is wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    /// Unix seconds.
    #[zeroize(skip)]
    pub created_at: u64,
    /// Wipes itself on drop.
    #[zeroize(skip)]
    key: Key,
}

#[derive(Clone)]
enum Key {
    Es256(SigningKey),
    /// The seed only, expanded for each use: small to hold and to wipe.
    MlDsa(Algorithm, zeroize::Zeroizing<[u8; 32]>),
}

/// The ML-DSA key pair of `alg` expanded from `seed` (AWS-LC, FIPS 204).
fn ml_dsa_key(alg: Algorithm, seed: &[u8; 32]) -> PqdsaKeyPair {
    use aws_lc_rs::signature::{ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};
    let set = match alg {
        Algorithm::MlDsa44 => &ML_DSA_44_SIGNING,
        Algorithm::MlDsa65 => &ML_DSA_65_SIGNING,
        Algorithm::MlDsa87 => &ML_DSA_87_SIGNING,
        Algorithm::Es256 => unreachable!("not an ML-DSA key"),
    };
    PqdsaKeyPair::from_seed(set, seed).expect("a 32-byte seed")
}

/// The field's JSON, keys in the order written. Wiped on drop.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Stored {
    v: u32,
    /// Version 2 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alg: Option<i64>,
    rp_id: String,
    credential_id: String,
    user_handle: String,
    user_name: String,
    user_display_name: String,
    private_key: String,
    created_at: u64,
}

impl Passkey {
    /// A new passkey with a fresh key of `alg` and a random 32-byte
    /// credential id.
    pub fn create(
        alg: Algorithm,
        rp_id: &str,
        user_handle: &[u8],
        user_name: &str,
        user_display_name: &str,
        now: u64,
    ) -> Self {
        let key = match alg {
            Algorithm::Es256 => Key::Es256(SigningKey::generate()),
            _ => {
                let mut seed = zeroize::Zeroizing::new([0u8; 32]);
                aws_lc_rs::rand::fill(&mut *seed).expect("system randomness");
                Key::MlDsa(alg, seed)
            }
        };
        Self {
            rp_id: rp_id.to_owned(),
            credential_id: crypto::generate_random_bytes(32).expect("system randomness"),
            user_handle: user_handle.to_vec(),
            user_name: user_name.to_owned(),
            user_display_name: user_display_name.to_owned(),
            created_at: now,
            key,
        }
    }

    pub fn algorithm(&self) -> Algorithm {
        match &self.key {
            Key::Es256(_) => Algorithm::Es256,
            Key::MlDsa(alg, _) => *alg,
        }
    }

    /// The stored field, or `None` for a version this build doesn't know or
    /// anything that doesn't parse: such a passkey is kept but never used.
    pub fn parse(text: &str) -> Option<Self> {
        let s: Stored = serde_json::from_str(text).ok()?;
        let raw = zeroize::Zeroizing::new(B64URL.decode(&s.private_key).ok()?);
        let key = match stored_algorithm(s.v, s.alg)? {
            Algorithm::Es256 => Key::Es256(SigningKey::from_pkcs8_der(&raw).ok()?),
            alg => Key::MlDsa(alg, zeroize::Zeroizing::new(raw.as_slice().try_into().ok()?)),
        };
        Some(Self {
            rp_id: s.rp_id.clone(),
            credential_id: B64URL.decode(&s.credential_id).ok()?,
            user_handle: B64URL.decode(&s.user_handle).ok()?,
            user_name: s.user_name.clone(),
            user_display_name: s.user_display_name.clone(),
            created_at: s.created_at,
            key,
        })
    }

    /// The stored field (secret: it holds the private key).
    pub fn to_text(&self) -> String {
        let (v, alg, private_key) = match &self.key {
            Key::Es256(k) => (
                VERSION_ES256,
                None,
                B64URL.encode(k.to_pkcs8_der().expect("a P-256 key encodes").as_bytes()),
            ),
            Key::MlDsa(alg, seed) => (VERSION_ALG, Some(alg.cose()), B64URL.encode(seed.as_slice())),
        };
        let s = Stored {
            v,
            alg,
            rp_id: self.rp_id.clone(),
            credential_id: B64URL.encode(&self.credential_id),
            user_handle: B64URL.encode(&self.user_handle),
            user_name: self.user_name.clone(),
            user_display_name: self.user_display_name.clone(),
            private_key,
            created_at: self.created_at,
        };
        serde_json::to_string(&s).expect("serializes")
    }

    /// The public key as SubjectPublicKeyInfo DER.
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => k
                .verifying_key()
                .to_public_key_der()
                .expect("a public key encodes")
                .into_vec(),
            Key::MlDsa(alg, seed) => ml_dsa_key(*alg, seed)
                .public_key()
                .as_der()
                .expect("a public key encodes")
                .as_ref()
                .to_vec(),
        }
    }

    /// The public key as a COSE_Key, CBOR.
    fn cose_key(&self) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                let (x, y) = (point.x().expect("uncompressed"), point.y().expect("uncompressed"));
                // {1: 2, 3: -7, -1: 1, -2: x, -3: y}
                let mut out = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
                out.extend(cbor_bytes(x));
                out.push(0x22);
                out.extend(cbor_bytes(y));
                out
            }
            Key::MlDsa(alg, seed) => {
                // {1: 7 (AKP), 3: alg, -1: pub} (RFC 9964 §3); alg is -48..=-50,
                // a one-byte negative integer: 0x38, -1 - alg.
                let mut out = vec![0xa3, 0x01, 0x07, 0x03, 0x38, (-1 - alg.cose()) as u8, 0x20];
                out.extend(cbor_bytes(ml_dsa_key(*alg, seed).public_key().as_ref()));
                out
            }
        }
    }

    /// The signature over `signed`: ES256 as ASN.1 DER, ML-DSA as its raw
    /// bytes (pure ML-DSA, empty context, hedged with fresh randomness).
    fn sign(&self, signed: &[u8]) -> Vec<u8> {
        match &self.key {
            Key::Es256(k) => {
                let signature: Signature = k.sign(signed);
                signature.to_der().as_bytes().to_vec()
            }
            Key::MlDsa(alg, seed) => {
                let key = ml_dsa_key(*alg, seed);
                let mut out = vec![0; key.algorithm().signature_len()];
                key.sign(signed, &mut out).expect("ML-DSA signs");
                out
            }
        }
    }

    /// rpIdHash ‖ flags ‖ signCount (always 0).
    fn authenticator_data(&self, flags: u8) -> Vec<u8> {
        let mut out = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        out.push(flags | FLAG_UP | FLAG_BE | FLAG_BS);
        out.extend([0; 4]);
        out
    }
}

/// The algorithm of a stored passkey of version `v`, or `None` for one this
/// build doesn't know.
fn stored_algorithm(v: u32, alg: Option<i64>) -> Option<Algorithm> {
    match (v, alg.map(Algorithm::from_cose)) {
        (VERSION_ES256, None) => Some(Algorithm::Es256),
        (VERSION_ALG, Some(Some(alg))) if alg != Algorithm::Es256 => Some(alg),
        _ => None,
    }
}

/// CBOR byte string header and bytes (lengths below 64 KiB).
fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = match b.len() {
        n @ 0..24 => vec![0x40 | n as u8],
        n @ 24..256 => vec![0x58, n as u8],
        n => vec![0x59, (n >> 8) as u8, n as u8],
    };
    out.extend(b);
    out
}

fn uv_flag(uv: bool) -> u8 {
    if uv { FLAG_UV } else { 0 }
}

/// What a registration returns to the relying party.
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// CBOR: `{"fmt": "none", "attStmt": {}, "authData": …}`.
    pub attestation_object: Vec<u8>,
    pub public_key_spki_der: Vec<u8>,
}

/// What an assertion returns to the relying party.
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// The signature over authenticatorData ‖ clientDataHash: ASN.1 DER for
    /// ES256, raw bytes for ML-DSA.
    pub signature: Vec<u8>,
}

/// The response to a registration; `uv`: the user was verified for it.
/// Attestation "none" signs nothing, so `client_data_hash` is not used.
pub fn registration(passkey: &Passkey, _client_data_hash: &[u8], uv: bool) -> Registration {
    let mut auth = passkey.authenticator_data(FLAG_AT | uv_flag(uv));
    auth.extend(RIEGEL_AAGUID);
    auth.extend((passkey.credential_id.len() as u16).to_be_bytes());
    auth.extend(&passkey.credential_id);
    auth.extend(passkey.cose_key());
    let mut att = vec![0xa3, 0x63];
    att.extend(b"fmt");
    att.push(0x64);
    att.extend(b"none");
    att.push(0x67);
    att.extend(b"attStmt");
    att.extend([0xa0, 0x68]);
    att.extend(b"authData");
    att.extend(cbor_bytes(&auth));
    Registration {
        credential_id: passkey.credential_id.clone(),
        authenticator_data: auth,
        attestation_object: att,
        public_key_spki_der: passkey.public_key_spki_der(),
    }
}

/// The response to an authentication; `uv`: the user was verified for it.
pub fn assertion(passkey: &Passkey, client_data_hash: &[u8], uv: bool) -> Assertion {
    let auth = passkey.authenticator_data(uv_flag(uv));
    let mut signed = auth.clone();
    signed.extend(client_data_hash);
    Assertion {
        credential_id: passkey.credential_id.clone(),
        user_handle: passkey.user_handle.clone(),
        authenticator_data: auth,
        signature: passkey.sign(&signed),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientDataKind {
    Create,
    Get,
}

/// clientDataJSON, for when Riegel is the WebAuthn client (the browser
/// host); on the iPhone the system makes it.
pub fn client_data_json(kind: ClientDataKind, challenge: &[u8], origin: &str) -> Vec<u8> {
    let kind = match kind {
        ClientDataKind::Create => "webauthn.create",
        ClientDataKind::Get => "webauthn.get",
    };
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":{},"crossOrigin":false}}"#,
        B64URL.encode(challenge),
        serde_json::to_string(origin).expect("serializes")
    )
    .into_bytes()
}

/// Whether a page at `origin` may use passkeys of `rp_id`: `origin` is an
/// `https` origin (or `http://localhost` with `rp_id` `localhost`), written
/// as browsers serialize it, and `rp_id` (lowercase, no trailing dot) is its
/// host or a parent domain of it that is not a public suffix. IP addresses
/// only match themselves.
pub fn rp_id_allowed(origin: &str, rp_id: &str) -> bool {
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    if url.origin().ascii_serialization() != origin
        || rp_id.is_empty()
        || rp_id.ends_with('.')
        || rp_id != rp_id.to_ascii_lowercase()
    {
        return false;
    }
    match (url.scheme(), url.host()) {
        ("http" | "https", Some(url::Host::Domain("localhost"))) => rp_id == "localhost",
        ("https", Some(url::Host::Domain(host))) => {
            (host == rp_id || host.ends_with(&format!(".{rp_id}")))
                && psl::suffix(rp_id.as_bytes()).is_none_or(|s| s.as_bytes() != rp_id.as_bytes())
        }
        ("https", Some(host)) => host.to_string() == rp_id,
        _ => false,
    }
}

/// The parts of a stored passkey that are not secret, read without decoding
/// its key, so lists and AutoFill identities stay cheap with thousands of
/// passkeys. `None` where [`Passkey::parse`] refuses the version or shape;
/// a key that does not decode fails only when the passkey is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    pub rp_id: String,
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    /// Unix seconds.
    pub created_at: u64,
}

impl Public {
    pub fn parse(text: &str) -> Option<Self> {
        use serde::de::IgnoredAny;
        /// [`Stored`] with the key skipped, never copied.
        #[derive(Deserialize)]
        struct Fields {
            v: u32,
            #[serde(default)]
            alg: Option<i64>,
            rp_id: String,
            credential_id: String,
            user_handle: String,
            user_name: String,
            #[allow(dead_code)]
            user_display_name: IgnoredAny,
            #[allow(dead_code)]
            private_key: IgnoredAny,
            created_at: u64,
        }
        let s: Fields = serde_json::from_str(text).ok()?;
        stored_algorithm(s.v, s.alg)?;
        Some(Self {
            rp_id: s.rp_id,
            credential_id: B64URL.decode(&s.credential_id).ok()?,
            user_handle: B64URL.decode(&s.user_handle).ok()?,
            user_name: s.user_name,
            created_at: s.created_at,
        })
    }
}

/// What may be shown of a stored passkey (never the key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub rp_id: String,
    pub user_name: String,
    /// Unix seconds.
    pub created_at: u64,
    /// False for a passkey from a newer version (or a damaged one): kept, never used.
    pub usable: bool,
}

impl Summary {
    /// Without decoding the key (see [`Public`]).
    pub fn of(text: &str) -> Self {
        match Public::parse(text) {
            Some(p) => Self {
                rp_id: p.rp_id,
                user_name: p.user_name,
                created_at: p.created_at,
                usable: true,
            },
            None => Self {
                rp_id: String::new(),
                user_name: String::new(),
                created_at: 0,
                usable: false,
            },
        }
    }

    /// "Passkey for example.com, octocat, created 2026-11-20".
    pub fn text(&self) -> String {
        if !self.usable {
            return "Passkey from a newer version".into();
        }
        format!(
            "Passkey for {}, {}, created {}",
            self.rp_id,
            self.user_name,
            date(self.created_at)
        )
    }
}

/// Unix seconds → `2026-11-20` (UTC).
fn date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;
    use p256::pkcs8::DecodePublicKey;

    fn sample() -> Passkey {
        Passkey::create(
            Algorithm::Es256,
            "example.com",
            b"user-1",
            "octocat",
            "Octo Cat",
            1_779_235_200,
        )
    }

    #[test]
    fn the_stored_form_round_trips_with_keys_in_order() {
        let p = sample();
        let text = p.to_text();
        let keys: Vec<&str> = text
            .trim_matches(|c| c == '{' || c == '}')
            .split(',')
            .map(|kv| kv.split(':').next().unwrap().trim_matches('"'))
            .collect();
        assert_eq!(
            keys,
            [
                "v",
                "rp_id",
                "credential_id",
                "user_handle",
                "user_name",
                "user_display_name",
                "private_key",
                "created_at"
            ]
        );
        let back = Passkey::parse(&text).unwrap();
        assert_eq!(back.to_text(), text);
        assert_eq!(back.credential_id.len(), 32);
        assert_eq!(back.user_handle, b"user-1");
        assert_eq!(
            Summary::of(&text).text(),
            "Passkey for example.com, octocat, created 2026-05-20"
        );
    }

    #[test]
    fn an_unknown_version_or_damaged_text_is_not_usable() {
        let text = sample().to_text().replacen(r#""v":1"#, r#""v":3"#, 1);
        assert!(Passkey::parse(&text).is_none());
        assert!(Passkey::parse("not json").is_none());
        assert!(!Summary::of(&text).usable);
        assert_eq!(Summary::of(&text).text(), "Passkey from a newer version");
    }

    #[test]
    fn the_public_parts_are_read_without_the_key() {
        let p = sample();
        let public = Public::parse(&p.to_text()).unwrap();
        assert_eq!(
            (public.rp_id.as_str(), &public.credential_id, &public.user_handle[..]),
            ("example.com", &p.credential_id, &b"user-1"[..])
        );
        // A key that doesn't decode: listed, refused only when used.
        let damaged = p.to_text().replace(&private_key_of(&p), "AAAA");
        assert_eq!(Public::parse(&damaged), Some(public));
        assert!(Passkey::parse(&damaged).is_none());
        assert!(Summary::of(&damaged).usable);
        let newer = p.to_text().replacen(r#""v":1"#, r#""v":3"#, 1);
        assert!(Public::parse(&newer).is_none());
        let without_key = p
            .to_text()
            .replace(&format!(r#""private_key":"{}","#, private_key_of(&p)), "");
        assert!(Public::parse(&without_key).is_none(), "the shape of a usable one");
    }

    fn private_key_of(p: &Passkey) -> String {
        let v: serde_json::Value = serde_json::from_str(&p.to_text()).unwrap();
        v["private_key"].as_str().unwrap().to_owned()
    }

    #[test]
    fn registration_and_assertion_have_the_fixed_shape() {
        let p = sample();
        let hash = Sha256::digest(b"client data");
        let reg = registration(&p, &hash, true);
        let auth = &reg.authenticator_data;
        assert_eq!(&auth[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(auth[32], FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);
        assert_eq!(&auth[33..37], &[0; 4]);
        assert_eq!(&auth[37..53], &RIEGEL_AAGUID);
        assert_eq!(&auth[53..55], &[0, 32]);
        assert_eq!(&auth[55..87], p.credential_id.as_slice());
        assert!(reg.attestation_object.ends_with(auth));

        let a = assertion(&p, &hash, false);
        assert_eq!(a.authenticator_data[32], FLAG_UP | FLAG_BE | FLAG_BS);
        assert_eq!(a.authenticator_data.len(), 37);
        let key = VerifyingKey::from_public_key_der(&reg.public_key_spki_der).unwrap();
        let mut signed = a.authenticator_data.clone();
        signed.extend(hash);
        key.verify(&signed, &Signature::from_der(&a.signature).unwrap())
            .unwrap();
    }

    #[test]
    fn client_data_is_exactly_the_webauthn_form() {
        assert_eq!(
            String::from_utf8(client_data_json(
                ClientDataKind::Get,
                b"\xff\x00",
                "https://example.com"
            ))
            .unwrap(),
            r#"{"type":"webauthn.get","challenge":"_wA","origin":"https://example.com","crossOrigin":false}"#
        );
        assert!(
            String::from_utf8(client_data_json(ClientDataKind::Create, b"c", "https://a.io"))
                .unwrap()
                .starts_with(r#"{"type":"webauthn.create","#)
        );
    }

    #[test]
    fn rp_ids_are_the_host_or_a_parent_domain_that_is_no_public_suffix() {
        let ok = |o: &str, r: &str| rp_id_allowed(o, r);
        assert!(ok("https://example.com", "example.com"), "exact host");
        assert!(ok("https://login.example.com", "example.com"), "parent domain");
        assert!(ok("https://a.b.example.co.uk", "example.co.uk"));
        assert!(ok("https://example.com:8443", "example.com"), "port ignored");
        assert!(ok("http://localhost:3000", "localhost"));
        assert!(!ok("ws://localhost:3000", "localhost"), "only http(s)");
        assert!(!ok("ftp://localhost", "localhost"));
        assert!(ok("https://user.github.io", "user.github.io"));

        assert!(!ok("https://login.example.com", "other.example.com"), "sibling");
        assert!(!ok("https://example.com", "login.example.com"), "child");
        assert!(!ok("https://evilexample.com", "example.com"), "suffix without a dot");
        assert!(!ok("https://example.co.uk", "co.uk"), "public suffix");
        assert!(!ok("https://example.com", "com"));
        assert!(!ok("https://user.github.io", "github.io"));
        assert!(!ok("https://intranet", "intranet"), "unknown single label");
        assert!(!ok("http://example.com", "example.com"), "http");
        assert!(!ok("http://localhost", "example.com"));
        assert!(!ok("https://Example.com", "example.com"), "not a serialized origin");
        assert!(!ok("https://example.com/login", "example.com"));
        assert!(!ok("https://example.com", "Example.com"), "uppercase rp id");
        assert!(!ok("https://example.com.", "example.com"), "trailing dot");
        assert!(!ok("https://example.com", "example.com."));
        assert!(!ok("https://example.com", ""));
        assert!(!ok("not a url", "example.com"));

        assert!(ok("https://192.168.1.10", "192.168.1.10"), "IP only exactly");
        assert!(!ok("https://192.168.1.10", "168.1.10"));
        assert!(!ok("https://192.168.1.10", "1.10"));
    }

    const ML_DSA: [Algorithm; 3] = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87];

    fn with_seed(alg: Algorithm, seed: [u8; 32]) -> Passkey {
        let mut p = Passkey::create(alg, "example.com", b"user-1", "octocat", "Octo Cat", 1_779_235_200);
        p.key = Key::MlDsa(alg, zeroize::Zeroizing::new(seed));
        p
    }

    /// RFC 9964 Appendix A.2 (all-zero seed): the same public key, and the
    /// same COSE key as the RFC's without its `kid` and `priv`.
    #[test]
    fn ml_dsa_keys_match_rfc_9964() {
        for (alg, json) in ML_DSA.into_iter().zip([
            include_str!("../testdata/rfc9964-ml-dsa-44.json"),
            include_str!("../testdata/rfc9964-ml-dsa-65.json"),
            include_str!("../testdata/rfc9964-ml-dsa-87.json"),
        ]) {
            let v: serde_json::Value = serde_json::from_str(json).unwrap();
            let rfc_key = hex::decode(v["key"].as_str().unwrap()).unwrap();
            let public = hex::decode(v["raw_public_key"].as_str().unwrap()).unwrap();
            let cose = with_seed(alg, [0; 32]).cose_key();
            assert!(cose.ends_with(&public), "{alg:?}");
            // The RFC's map: {2: kid (32 bytes), 1: 7, 3: alg, -1: pub, -2: priv}.
            assert_eq!(rfc_key[..4], [0xa5, 0x02, 0x58, 0x20]);
            assert_eq!(cose[0], 0xa3);
            assert!(rfc_key[36..].starts_with(&cose[1..]), "{alg:?}");
        }
    }

    /// An ML-DSA passkey is stored as version 2 with its alg and seed, and
    /// signs the same after a round trip.
    #[test]
    fn an_ml_dsa_passkey_round_trips_as_version_2() {
        for alg in ML_DSA {
            let p = with_seed(alg, [7; 32]);
            let text = p.to_text();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!((v["v"].as_u64(), v["alg"].as_i64()), (Some(2), Some(alg.cose())));
            assert_eq!(B64URL.decode(private_key_of(&p)).unwrap(), [7; 32]);
            let back = Passkey::parse(&text).unwrap();
            assert_eq!((back.algorithm(), back.to_text()), (alg, text.clone()));
            assert_eq!(back.cose_key(), p.cose_key());
            assert!(Public::parse(&text).is_some());
            assert!(Summary::of(&text).usable);
        }
        // ES256 stays version 1, without `alg`.
        let es = sample().to_text();
        assert!(es.starts_with(r#"{"v":1,"rp_id":"#), "{es}");
    }

    /// Stored forms this build doesn't know are kept but never used.
    #[test]
    fn unknown_algorithms_and_mixed_versions_are_not_usable() {
        let p = with_seed(Algorithm::MlDsa65, [7; 32]);
        let text = p.to_text();
        for bad in [
            text.replacen(r#""alg":-49"#, r#""alg":-51"#, 1),
            text.replacen(r#""alg":-49"#, r#""alg":-7"#, 1),
            text.replacen(r#""v":2"#, r#""v":1"#, 1),
            text.replacen(&private_key_of(&p), &B64URL.encode([7; 31]), 1),
            sample().to_text().replacen(r#""v":1"#, r#""v":2"#, 1),
        ] {
            assert!(Passkey::parse(&bad).is_none(), "{bad}");
        }
        let unknown = text.replacen(r#""alg":-49"#, r#""alg":-51"#, 1);
        assert!(!Summary::of(&unknown).usable);
    }

    #[test]
    fn a_site_gets_the_first_algorithm_it_lists_that_riegel_supports() {
        use Algorithm::*;
        assert_eq!(Algorithm::choose(&[]), Some(Es256), "the WebAuthn default");
        assert_eq!(Algorithm::choose(&[-49, -48, -50, -7, -8, -257]), Some(MlDsa65));
        assert_eq!(Algorithm::choose(&[-8, -7, -48]), Some(Es256));
        assert_eq!(Algorithm::choose(&[-257, -50]), Some(MlDsa87));
        assert_eq!(Algorithm::choose(&[-8, -257]), None);
    }

    /// An assertion with the largest parameter set fits a 512 KiB stack (an
    /// Apple secondary thread's, where the AutoFill extension may sign).
    #[test]
    fn ml_dsa_87_signs_on_a_small_stack() {
        let p = Passkey::create(Algorithm::MlDsa87, "example.com", b"u", "n", "d", 0);
        let reg = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                let a = assertion(&p, &Sha256::digest(b"client data"), true);
                (registration(&p, &[0; 32], true), a.signature.len())
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(reg.1, 4627);
        assert!(reg.0.attestation_object.len() > 2592);
    }
}
