// Checks a registration and an assertion made by riegel-core with an
// independent WebAuthn verifier (@simplewebauthn/server). The fixture comes
// from `cargo run -p riegel-core --example webauthn_fixture`; scripts/check.sh
// passes its path in RIEGEL_WEBAUTHN_FIXTURE.
import { expect, test } from "bun:test";
import { verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";
import {
  convertCOSEtoPKCS,
  decodeAttestationObject,
  isoBase64URL,
  parseAuthenticatorData,
} from "@simplewebauthn/server/helpers";

const path = process.env.RIEGEL_WEBAUTHN_FIXTURE;
if (!path) throw new Error("set RIEGEL_WEBAUTHN_FIXTURE to the output of the webauthn_fixture example");
const f = await Bun.file(path).json();
const bytes = (s: string) => isoBase64URL.toBuffer(s);

async function register() {
  return verifyRegistrationResponse({
    response: {
      id: f.credential_id,
      rawId: f.credential_id,
      type: "public-key",
      clientExtensionResults: {},
      response: { clientDataJSON: f.create_client_data, attestationObject: f.attestation_object },
    },
    expectedChallenge: f.create_challenge,
    expectedOrigin: f.origin,
    expectedRPID: f.rp_id,
    requireUserVerification: true,
    supportedAlgorithmIDs: [-7],
  });
}

function authenticate(publicKey: Uint8Array, signature: string) {
  return verifyAuthenticationResponse({
    response: {
      id: f.credential_id,
      rawId: f.credential_id,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: f.get_client_data,
        authenticatorData: f.authenticator_data,
        signature,
        userHandle: f.user_handle,
      },
    },
    expectedChallenge: f.get_challenge,
    expectedOrigin: f.origin,
    expectedRPID: f.rp_id,
    credential: { id: f.credential_id, publicKey, counter: 0 },
    requireUserVerification: true,
  });
}

test("a registration verifies: attestation none, key, rp id hash, flags, origin and challenge", async () => {
  const reg = await register();
  expect(reg.verified).toBe(true);
  const info = reg.registrationInfo!;
  expect(info.fmt).toBe("none");
  expect(info.aaguid).toBe("7fb79cb4-1c3e-4231-9102-406855dd4a71");
  expect(info.credential.id).toBe(f.credential_id);
  expect(info.userVerified).toBe(true);
  expect(info.credentialDeviceType).toBe("multiDevice");
  expect(info.credentialBackedUp).toBe(true);
  expect(info.origin).toBe(f.origin);
  expect(info.rpID).toBe(f.rp_id);

  const auth = parseAuthenticatorData(decodeAttestationObject(bytes(f.attestation_object)).get("authData"));
  expect(auth.flags).toMatchObject({ up: true, uv: true, be: true, bs: true, at: true, ed: false });
  expect(auth.counter).toBe(0);
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(f.rp_id)));
  expect(auth.rpIdHash).toEqual(rpIdHash);

  // The COSE key in authData is the SPKI public key the host reports.
  const spki = await crypto.subtle.importKey(
    "spki",
    bytes(f.public_key_spki),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"],
  );
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", spki));
  expect(convertCOSEtoPKCS(auth.credentialPublicKey!)).toEqual(raw);

  const client = JSON.parse(new TextDecoder().decode(bytes(f.create_client_data)));
  expect(client).toEqual({ type: "webauthn.create", challenge: f.create_challenge, origin: f.origin, crossOrigin: false });
});

test("an assertion verifies with the registered key, and a changed signature does not", async () => {
  const publicKey = (await register()).registrationInfo!.credential.publicKey;
  const ok = await authenticate(publicKey, f.signature);
  expect(ok.verified).toBe(true);
  expect(ok.authenticationInfo.userVerified).toBe(true);
  expect(ok.authenticationInfo.newCounter).toBe(0);
  expect(new TextDecoder().decode(bytes(f.user_handle))).toBe("user-handle-1");

  const sig = bytes(f.signature);
  sig[sig.length - 1] ^= 1;
  const bad = await authenticate(publicKey, isoBase64URL.fromBuffer(sig)).catch(() => ({ verified: false }));
  expect(bad.verified).toBe(false);
});
