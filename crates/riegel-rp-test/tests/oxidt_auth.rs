//! A passkey made by `riegel_core::passkey` registers and signs in against
//! oxidt-auth's relying party, with the client data from `client_data_json`:
//! ES256 and ML-DSA, each verified by another implementation (oxidt-auth's
//! ring and aws-lc-rs).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use oxidt_auth::webauthn::{RelyingParty, generate_challenge, verify_authentication, verify_registration};
use riegel_core::passkey::{Algorithm, ClientDataKind, Passkey, assertion, client_data_json, registration};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn b(v: &[u8]) -> String {
    B64URL.encode(v)
}

#[test]
fn a_riegel_passkey_registers_and_signs_in() {
    for alg in [
        Algorithm::Es256,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
    ] {
        registers_and_signs_in(alg);
    }
}

/// What oxidt-auth offers, in its order, is what Riegel creates.
#[test]
fn riegel_creates_what_oxidt_auth_prefers() {
    let rp = RelyingParty::from_base_url("https://example.com").unwrap();
    let options = oxidt_auth::webauthn::registration_options(&rp, "c", b"u", "n", "d", &[]);
    let offered: Vec<i64> = options["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(Algorithm::choose(&offered), Some(Algorithm::MlDsa65));
}

fn registers_and_signs_in(alg: Algorithm) {
    // The page is on a subdomain; the rp id is the parent domain.
    let rp = RelyingParty {
        rp_id: "example.com".into(),
        origin: "https://login.example.com".into(),
    };
    let created = Passkey::create(alg, &rp.rp_id, b"user-1", "octocat", "Octo Cat", 1_779_235_200);
    // Signed with the key as stored, as the host does.
    let passkey = Passkey::parse(&created.to_text()).unwrap();

    let challenge = generate_challenge().unwrap();
    let client_data = client_data_json(ClientDataKind::Create, &B64URL.decode(&challenge).unwrap(), &rp.origin);
    // oxidt-auth requires user verification in both ceremonies.
    let reg = registration(&passkey, &Sha256::digest(&client_data), true);
    let id = b(&reg.credential_id);
    let registered = verify_registration(
        &rp,
        &challenge,
        &json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "clientDataJSON": b(&client_data),
                "attestationObject": b(&reg.attestation_object),
                "transports": ["internal"],
            },
        }),
    )
    .unwrap_or_else(|e| panic!("{alg:?}: {e}"));
    assert_eq!(registered.credential_id, id);
    assert!(registered.backed_up);

    let challenge = generate_challenge().unwrap();
    let client_data = client_data_json(ClientDataKind::Get, &B64URL.decode(&challenge).unwrap(), &rp.origin);
    let a = assertion(&passkey, &Sha256::digest(&client_data), true);
    let credential = |signature: &[u8]| -> Value {
        json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "clientDataJSON": b(&client_data),
                "authenticatorData": b(&a.authenticator_data),
                "signature": b(signature),
                "userHandle": b(&a.user_handle),
            },
        })
    };
    let key = &registered.public_key_cose;
    let signed_in = verify_authentication(&rp, &challenge, &credential(&a.signature), key, 0)
        .unwrap_or_else(|e| panic!("{alg:?}: {e}"));
    assert_eq!(signed_in.sign_count, 0);
    assert!(signed_in.backed_up);

    let mut bad = a.signature.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(verify_authentication(&rp, &challenge, &credential(&bad), key, 0).is_err());
    // Another site's relying party refuses it.
    let other = RelyingParty::from_base_url("https://example.org").unwrap();
    assert!(verify_authentication(&other, &challenge, &credential(&a.signature), key, 0).is_err());
}
