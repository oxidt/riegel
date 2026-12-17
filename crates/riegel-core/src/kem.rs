//! Device keys: HPKE (RFC 9180) in base mode with HKDF-SHA256 and AES-256-GCM,
//! over DHKEM(P-256, HKDF-SHA256) or the post-quantum hybrid MLKEM768-P256,
//! plus the small helpers the sync protocol derives its keys with. See
//! `docs/sync-protocol.md`.

use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use hpke::hybrid_array::typenum::Unsigned;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result};

type Aead = hpke::aead::AesGcm256;
type Kdf = hpke::kdf::HkdfSha256;
type P256 = hpke::kem::DhP256HkdfSha256;
type Hybrid = hpke::kem::MlKem768P256;

/// The `alg` of a device whose key is an HPKE P-256 key pair held in the
/// vault payload. Other kinds (e.g. a Secure Enclave key) get their own name.
pub const ALG_P256: &str = "hpke-p256-sha256-aes256gcm";

/// The `alg` of a device whose key is an HPKE MLKEM768-P256 key pair (KEM id
/// 0x0050 of draft-ietf-hpke-pq-04) held in the vault payload. The draft is
/// in the name: a final standard that changes the KEM gets a new one.
pub const ALG_MLKEM768_P256: &str = "hpke-mlkem768p256-draft04-sha256-aes256gcm";

/// The KEM of a device key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    /// DHKEM(P-256, HKDF-SHA256). A large quantum computer breaks it.
    P256,
    /// ML-KEM-768 combined with P-256: secure while either half holds.
    MlKem768P256,
}

impl Alg {
    /// Its `alg` in the device list.
    pub fn name(self) -> &'static str {
        match self {
            Alg::P256 => ALG_P256,
            Alg::MlKem768P256 => ALG_MLKEM768_P256,
        }
    }

    /// The `alg` this build knows, or `None`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            ALG_P256 => Some(Alg::P256),
            ALG_MLKEM768_P256 => Some(Alg::MlKem768P256),
            _ => None,
        }
    }
}

/// A device's private key: the 32-byte P-256 scalar, or the 32-byte seed of an
/// MLKEM768-P256 key. Same length, so the [`Alg`] is kept beside it. Wiped on drop.
pub type KemSecret = Zeroizing<[u8; 32]>;

/// A fresh key pair for a new device key, recovery kit or join request:
/// always [`Alg::MlKem768P256`] (P-256 keys are only ever kept, never made).
pub fn generate() -> (KemSecret, Vec<u8>) {
    generate_with(Alg::MlKem768P256)
}

/// A fresh key pair of `alg`: (private key, public key).
pub fn generate_with(alg: Alg) -> (KemSecret, Vec<u8>) {
    match alg {
        Alg::P256 => generate_k::<P256>(),
        Alg::MlKem768P256 => generate_k::<Hybrid>(),
    }
}

fn generate_k<K: hpke::Kem>() -> (KemSecret, Vec<u8>) {
    let (sk, pk) = K::gen_keypair();
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&sk.to_bytes());
    (secret, pk.to_bytes().to_vec())
}

/// The public key of `secret` as an `alg` key, or `None` if it is not one.
pub fn public_key(alg: Alg, secret: &[u8]) -> Option<Vec<u8>> {
    match alg {
        Alg::P256 => public_key_k::<P256>(secret),
        Alg::MlKem768P256 => public_key_k::<Hybrid>(secret),
    }
}

fn public_key_k<K: hpke::Kem>(secret: &[u8]) -> Option<Vec<u8>> {
    let sk = K::PrivateKey::from_bytes(secret).ok()?;
    Some(K::sk_to_pk(&sk).to_bytes().to_vec())
}

/// Single-shot seal to `alg` `public_key`: `enc ‖ ciphertext`.
pub fn seal(alg: Alg, public_key: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    match alg {
        Alg::P256 => seal_k::<P256>(public_key, info, aad, plaintext),
        Alg::MlKem768P256 => seal_k::<Hybrid>(public_key, info, aad, plaintext),
    }
}

fn seal_k<K: hpke::Kem>(public_key: &[u8], info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let pk = K::PublicKey::from_bytes(public_key).map_err(|_| Error::Malformed)?;
    let (enc, ct) = hpke::single_shot_seal::<Aead, Kdf, K>(&OpModeS::Base, &pk, info, plaintext, aad)
        .map_err(|_| Error::Malformed)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens what [`seal`] made for the holder of `alg` `secret`. Any failure
/// is [`Error::Unlock`]: not for this key, or altered.
pub fn open(alg: Alg, secret: &[u8], info: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match alg {
        Alg::P256 => open_k::<P256>(secret, info, aad, sealed),
        Alg::MlKem768P256 => open_k::<Hybrid>(secret, info, aad, sealed),
    }
}

fn open_k<K: hpke::Kem>(secret: &[u8], info: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // The encapsulated key (65 bytes for P-256, 1153 for MLKEM768-P256) precedes the ciphertext.
    let enc_len = <K::EncappedKey as Serializable>::OutputSize::USIZE;
    if sealed.len() < enc_len {
        return Err(Error::Unlock);
    }
    let sk = K::PrivateKey::from_bytes(secret).map_err(|_| Error::Unlock)?;
    let enc = K::EncappedKey::from_bytes(&sealed[..enc_len]).map_err(|_| Error::Unlock)?;
    let pt = hpke::single_shot_open::<Aead, Kdf, K>(&OpModeR::Base, &sk, &enc, info, &sealed[enc_len..], aad)
        .map_err(|_| Error::Unlock)?;
    Ok(Zeroizing::new(pt))
}

/// HKDF-SHA256 (no salt) of `ikm`, expanded to 32 bytes for `label`.
pub fn derive(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(label, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// Constant-time check of an HMAC tag.
pub fn hmac_verify(key: &[u8], message: &[u8], tag: &[u8]) -> bool {
    let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    mac.verify_slice(tag).is_ok()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::Kem as _;

    fn hex(s: &str) -> Vec<u8> {
        ::hex::decode(s).unwrap()
    }

    // RFC 9180 test vectors (CFRG draft-irtf-cfrg-hpke test-vectors.json at
    // 5f503c5, the set published with the RFC): mode 0 (base), kem_id 16
    // DHKEM(P-256, HKDF-SHA256), kdf_id 1 HKDF-SHA256, aead_id 2 AES-256-GCM.
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_R: &str = "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3";
    const IKM_E: &str = "a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c";
    const SK_RM: &str = "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2";
    const SK_EM: &str = "90345e3a1d116c1dd39ae76d95ab858c142223a63e44f8f85318cfa91a84858e";
    const PK_RM: &str = "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c";
    const ENC: &str = "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    /// (aad, ct) for sequence numbers 0 and 1.
    const CTS: [(&str, &str); 2] = [
        (
            "436f756e742d30",
            "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
        ),
        (
            "436f756e742d31",
            "b4e7c90d1dd62cb563694956eb517ab55d5e7d1f6366a0066c04ababaa444dbaf60a30d7bb7d3e91b969762dee",
        ),
    ];
    /// (exporter_context, exported_value), L = 32.
    const EXPORTS: [(&str, &str); 2] = [
        ("", "7a4c2b89e1909fb0e3ca42d5040f4c2d8346dc0643d787b8474e804f8f72798e"),
        ("00", "3ca0e7e10b601a32edd2f91c49bac766892c52bde2df01a6126320c6e6eb8af1"),
    ];

    /// Hands out fixed bytes: makes the sender's ephemeral key `ikmE`.
    struct Fixed(Vec<u8>);

    impl rand_core::TryRng for Fixed {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
            let n = dst.len();
            dst.copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Fixed {}

    #[test]
    fn rfc9180_vectors_p256_sha256_aes256gcm_base() {
        // DeriveKeyPair.
        let (sk_r, pk_r) = P256::derive_keypair(&hex(IKM_R));
        assert_eq!(sk_r.to_bytes().to_vec(), hex(SK_RM));
        assert_eq!(pk_r.to_bytes().to_vec(), hex(PK_RM));
        let (sk_e, _) = P256::derive_keypair(&hex(IKM_E));
        assert_eq!(sk_e.to_bytes().to_vec(), hex(SK_EM));
        assert_eq!(public_key(Alg::P256, &hex(SK_RM)).unwrap(), hex(PK_RM));

        // Sender: with ikmE as its randomness it produces the vector's enc and ciphertexts.
        let (enc, mut sender) =
            hpke::setup_sender_with_rng::<Aead, Kdf, P256>(&OpModeS::Base, &pk_r, &hex(INFO), &mut Fixed(hex(IKM_E)))
                .unwrap();
        assert_eq!(enc.to_bytes().to_vec(), hex(ENC));
        for (aad, ct) in CTS {
            assert_eq!(sender.seal(&hex(PT), &hex(aad)).unwrap(), hex(ct));
        }

        // Receiver.
        let enc = <P256 as hpke::Kem>::EncappedKey::from_bytes(&hex(ENC)).unwrap();
        let mut receiver = hpke::setup_receiver::<Aead, Kdf, P256>(&OpModeR::Base, &sk_r, &enc, &hex(INFO)).unwrap();
        for (aad, ct) in CTS {
            assert_eq!(receiver.open(&hex(ct), &hex(aad)).unwrap(), hex(PT));
        }
        for (context, value) in EXPORTS {
            let mut out = [0u8; 32];
            receiver.export(&hex(context), &mut out).unwrap();
            assert_eq!(out.to_vec(), hex(value));
        }

        // Our single-shot wrapper opens the first vector ciphertext.
        let sealed = [hex(ENC), hex(CTS[0].1)].concat();
        assert_eq!(
            *open(Alg::P256, &hex(SK_RM), &hex(INFO), &hex(CTS[0].0), &sealed).unwrap(),
            hex(PT)
        );
    }

    /// draft-ietf-hpke-pq test vector (hpkewg/hpke-pq at 6433c8f, as vendored by rust-hpke
    /// 0.15.1 in `test-vectors/pq-6433c8f.json`): mode 0 (base), kem_id 0x0050
    /// MLKEM768-P256, kdf_id 1 HKDF-SHA256, aead_id 1 AES-128-GCM. The set has no
    /// AES-256-GCM vector for this KEM; AES-256-GCM is checked by the P-256 vector.
    #[test]
    fn hpke_pq_vectors_mlkem768p256_sha256_base() {
        #[derive(serde::Deserialize)]
        struct Encryption {
            aad: String,
            ct: String,
            pt: String,
        }
        #[derive(serde::Deserialize)]
        struct Export {
            exporter_context: String,
            exported_value: String,
        }
        #[derive(serde::Deserialize)]
        #[allow(non_snake_case)]
        struct Vector {
            info: String,
            ikmR: String,
            ikmE: String,
            skRm: String,
            pkRm: String,
            enc: String,
            encryptions: Vec<Encryption>,
            exports: Vec<Export>,
        }
        type Aead128 = hpke::aead::AesGcm128;
        let tv: Vector = serde_json::from_str(include_str!("../testdata/hpke-mlkem768p256-base.json")).unwrap();

        // DeriveKeyPair.
        let (sk_r, pk_r) = Hybrid::derive_keypair(&hex(&tv.ikmR));
        assert_eq!(sk_r.to_bytes().to_vec(), hex(&tv.skRm));
        assert_eq!(pk_r.to_bytes().to_vec(), hex(&tv.pkRm));
        assert_eq!(public_key(Alg::MlKem768P256, &hex(&tv.skRm)).unwrap(), hex(&tv.pkRm));

        // Sender: with ikmE as its randomness it produces the vector's enc and ciphertexts.
        let (enc, mut sender) = hpke::setup_sender_with_rng::<Aead128, Kdf, Hybrid>(
            &OpModeS::Base,
            &pk_r,
            &hex(&tv.info),
            &mut Fixed(hex(&tv.ikmE)),
        )
        .unwrap();
        assert_eq!(enc.to_bytes().to_vec(), hex(&tv.enc));
        for e in &tv.encryptions {
            assert_eq!(sender.seal(&hex(&e.pt), &hex(&e.aad)).unwrap(), hex(&e.ct));
        }

        // Receiver.
        let enc = <Hybrid as hpke::Kem>::EncappedKey::from_bytes(&hex(&tv.enc)).unwrap();
        let mut receiver =
            hpke::setup_receiver::<Aead128, Kdf, Hybrid>(&OpModeR::Base, &sk_r, &enc, &hex(&tv.info)).unwrap();
        for e in &tv.encryptions {
            assert_eq!(receiver.open(&hex(&e.ct), &hex(&e.aad)).unwrap(), hex(&e.pt));
        }
        for x in &tv.exports {
            let mut out = [0u8; 32];
            receiver.export(&hex(&x.exporter_context), &mut out).unwrap();
            assert_eq!(out.to_vec(), hex(&x.exported_value));
        }
    }

    #[test]
    fn seal_open_round_trip_and_binding() {
        for alg in [Alg::P256, Alg::MlKem768P256] {
            let (sk, pk) = generate_with(alg);
            assert_eq!(public_key(alg, &*sk).unwrap(), pk);
            let sealed = seal(alg, &pk, b"info", b"aad", b"secret").unwrap();
            assert_eq!(*open(alg, &*sk, b"info", b"aad", &sealed).unwrap(), b"secret");
            assert!(open(alg, &*sk, b"other", b"aad", &sealed).is_err());
            assert!(open(alg, &*sk, b"info", b"other", &sealed).is_err());
            let (other, _) = generate_with(alg);
            assert!(open(alg, &*other, b"info", b"aad", &sealed).is_err());
            assert!(open(alg, &*sk, b"info", b"aad", &sealed[..40]).is_err());
            let mut flipped = sealed.clone();
            *flipped.last_mut().unwrap() ^= 1;
            assert!(open(alg, &*sk, b"info", b"aad", &flipped).is_err());
        }
    }

    #[test]
    fn algs_do_not_mix_and_names_round_trip() {
        let (p_sk, p_pk) = generate_with(Alg::P256);
        let (h_sk, h_pk) = generate_with(Alg::MlKem768P256);
        assert_eq!((p_pk.len(), h_pk.len()), (65, 1249));
        // A key of one alg is not a public key of the other.
        assert!(seal(Alg::MlKem768P256, &p_pk, b"i", b"", b"x").is_err());
        assert!(seal(Alg::P256, &h_pk, b"i", b"", b"x").is_err());
        // Opening with the wrong alg fails, never yields a plaintext.
        let sealed = seal(Alg::MlKem768P256, &h_pk, b"i", b"", b"x").unwrap();
        assert!(open(Alg::P256, &*h_sk, b"i", b"", &sealed).is_err());
        let sealed = seal(Alg::P256, &p_pk, b"i", b"", b"x").unwrap();
        assert!(open(Alg::MlKem768P256, &*p_sk, b"i", b"", &sealed).is_err());
        // New keys are always the hybrid.
        assert_eq!(generate().1.len(), h_pk.len());
        for alg in [Alg::P256, Alg::MlKem768P256] {
            assert_eq!(Alg::from_name(alg.name()), Some(alg));
        }
        assert_eq!(Alg::from_name("hpke-unknown"), None);
    }
}
