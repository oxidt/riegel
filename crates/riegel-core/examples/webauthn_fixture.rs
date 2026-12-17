//! Prints one registration and one assertion made by `riegel_core::passkey`
//! as JSON (binary values base64url), for the independent WebAuthn verifier
//! in `scripts/webauthn` (run by `scripts/check.sh`).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use riegel_core::passkey::{Algorithm, ClientDataKind, Passkey, assertion, client_data_json, registration};
use sha2::{Digest, Sha256};

fn main() {
    let (origin, rp_id) = ("https://login.example.com", "example.com");
    let (create_challenge, get_challenge) = (b"riegel create challenge", b"riegel get challenge");
    let created = Passkey::create(
        Algorithm::Es256,
        rp_id,
        b"user-handle-1",
        "octocat",
        "Octo Cat",
        1_779_235_200,
    );
    // Signed with the key as stored, not the one in memory.
    let passkey = Passkey::parse(&created.to_text()).expect("own passkey parses");

    let create_data = client_data_json(ClientDataKind::Create, create_challenge, origin);
    let reg = registration(&passkey, &Sha256::digest(&create_data), true);
    let get_data = client_data_json(ClientDataKind::Get, get_challenge, origin);
    let a = assertion(&passkey, &Sha256::digest(&get_data), true);

    let b = |v: &[u8]| B64URL.encode(v);
    let fixture = serde_json::json!({
        "origin": origin,
        "rp_id": rp_id,
        "create_challenge": b(create_challenge),
        "get_challenge": b(get_challenge),
        "credential_id": b(&reg.credential_id),
        "create_client_data": b(&create_data),
        "attestation_object": b(&reg.attestation_object),
        "public_key_spki": b(&reg.public_key_spki_der),
        "get_client_data": b(&get_data),
        "authenticator_data": b(&a.authenticator_data),
        "signature": b(&a.signature),
        "user_handle": b(&a.user_handle),
    });
    println!("{fixture}");
}
