// The pure parts of passkey support (src/passkey.ts).
import { describe, expect, test } from "bun:test";
import {
  acceptPageMessage,
  buildAsserted,
  buildCreated,
  createArgs,
  encodeRequest,
  fromB64url,
  getArgs,
  goesNative,
  matchArgs,
  type PasskeyRequest,
  refusalOutcome,
  senderOrigin,
  toB64url,
} from "../src/passkey";

const bytes = (...b: number[]) => new Uint8Array(b);
const same = (a: ArrayBuffer, b: BufferSource) =>
  expect(new Uint8Array(a)).toEqual(ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b));

// Stand-ins for the page's classes; like the real ones, their accessors have
// no setter, so a result built by assignment would throw.
class Getters {
  constructor() {
    throw new TypeError("Illegal constructor");
  }
}
for (const name of ["id", "rawId", "type", "response", "clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
  Object.defineProperty(Getters.prototype, name, { get: () => { throw new TypeError("Illegal invocation"); } });
}
class FakeCredential extends Getters {}
class FakeAttestation extends Getters {}
class FakeAssertion extends Getters {}
const protos = { credential: FakeCredential.prototype, attestation: FakeAttestation.prototype, assertion: FakeAssertion.prototype };

function roundTrip(req: PasskeyRequest): PasskeyRequest {
  return JSON.parse(JSON.stringify(req));
}

describe("options", () => {
  test("creation options survive the trip as base64url, whatever the BufferSource", () => {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const backing = bytes(9, 9, 1, 2, 3, 9);
    const userId = new DataView(backing.buffer, 2, 3); // a view into a larger buffer
    const excluded = [bytes(0xff, 0xfe, 0xfd).buffer, bytes(0)];
    const req = roundTrip(
      encodeRequest("create", {
        publicKey: {
          rp: { id: "example.com", name: "Example" },
          user: { id: userId, name: "octocat", displayName: "Octo Cat" },
          challenge: challenge.buffer,
          pubKeyCredParams: [{ type: "public-key", alg: -8 }, { type: "public-key", alg: -7 }],
          excludeCredentials: excluded.map((id) => ({ type: "public-key" as const, id })),
          authenticatorSelection: { userVerification: "required", authenticatorAttachment: "platform" },
          extensions: { credProps: true },
        },
      }),
    );
    if (req.kind !== "create") throw new Error("kind");
    const o = req.options;
    same(fromB64url(o.challenge), challenge);
    same(fromB64url(o.user.id), bytes(1, 2, 3));
    expect(o.exclude.map(fromB64url).map((b) => [...new Uint8Array(b)])).toEqual([[0xff, 0xfe, 0xfd], [0]]);
    expect(o).toMatchObject({ rpId: "example.com", algorithms: [-8, -7], attachment: "platform", userVerification: "required" });
    expect(o.user).toMatchObject({ name: "octocat", displayName: "Octo Cat" });
    expect(o.exclude[0]).toBe("__79"); // url-safe alphabet, no padding
  });

  test("request options keep the allow list and the mediation", () => {
    const req = roundTrip(
      encodeRequest("get", {
        mediation: "conditional",
        publicKey: { challenge: bytes(1, 2), allowCredentials: [{ type: "public-key", id: bytes(7, 7) }] },
      }),
    );
    expect(req).toEqual({ kind: "get", options: { challenge: "AQI", allow: ["Bwc"], mediation: "conditional" } });
  });

  test("base64url round trips every byte", () => {
    const all = Uint8Array.from({ length: 256 }, (_, i) => i);
    same(fromB64url(toB64url(all)), all);
  });
});

describe("routing", () => {
  const create = (algorithms: number[], attachment?: string): PasskeyRequest => ({
    kind: "create",
    options: { user: { id: "AA", name: "u", displayName: "" }, challenge: "AA", algorithms, exclude: [], attachment },
  });
  test("the browser takes what Riegel can't serve, without asking", () => {
    expect(goesNative(create([-257]))).toBe(true);
    expect(goesNative(create([-8, -257]))).toBe(true);
    expect(goesNative(create([-7], "cross-platform"))).toBe(true);
    expect(goesNative({ kind: "get", options: { challenge: "AA", allow: [], mediation: "conditional" } })).toBe(true);
  });
  test("Riegel asks for the rest", () => {
    expect(goesNative(create([]))).toBe(false); // the default includes ES256
    expect(goesNative(create([-257, -7], "platform"))).toBe(false);
    expect(goesNative(create([-49, -257]))).toBe(false); // ML-DSA only
    expect(goesNative(create([-48]))).toBe(false);
    expect(goesNative({ kind: "get", options: { challenge: "AA", allow: [], mediation: "optional" } })).toBe(false);
  });
  test("host refusals: excluded rejects, the browser takes the rest it can serve", () => {
    expect(refusalOutcome("excluded")).toMatchObject({ type: "error", name: "InvalidStateError" });
    expect(refusalOutcome("uv_unavailable")).toEqual({ type: "native" });
    expect(refusalOutcome("unsupported_algorithm")).toEqual({ type: "native" });
    expect(refusalOutcome(undefined)).toBeNull();
  });
});

describe("origin", () => {
  const tab = { url: "https://login.example.com/path" };
  test("comes from the sender, top frame, https or localhost only", () => {
    expect(senderOrigin({ frameId: 0, origin: "https://login.example.com", tab })).toBe("https://login.example.com");
    expect(senderOrigin({ frameId: 0, tab })).toBe("https://login.example.com");
    expect(senderOrigin({ frameId: 0, origin: "http://localhost:3000", tab })).toBe("http://localhost:3000");
    expect(senderOrigin({ frameId: 1, origin: "https://login.example.com", tab })).toBeNull();
    expect(senderOrigin({ frameId: 0, origin: "https://login.example.com" })).toBeNull();
    expect(senderOrigin({ frameId: 0, origin: "http://example.com", tab })).toBeNull();
    expect(senderOrigin({ frameId: 0, origin: "null", tab })).toBeNull();
  });

  test("an origin or rp id hidden in the message does not replace the sender's origin", () => {
    const sender = senderOrigin({ frameId: 0, origin: "https://login.example.com", tab })!;
    const forged = { origin: "https://bank.example", rp_id: "bank.example" };
    const get = { kind: "get" as const, options: { challenge: "AA", allow: ["Bwc"], ...forged } };
    expect(matchArgs(get, sender)).toEqual({ origin: sender, rp_id: "login.example.com", allow: ["Bwc"] });
    expect(getArgs(get, sender, "e1")).toMatchObject({ origin: sender, rp_id: "login.example.com", user_verification: "preferred" });
    const create = {
      kind: "create" as const,
      options: { rpId: "example.com", user: { id: "AA", name: "u", displayName: "U" }, challenge: "AA", algorithms: [-7], exclude: [], userVerification: "bogus", ...forged },
    };
    expect(createArgs(create, sender)).toEqual({
      origin: sender,
      rp_id: "example.com",
      user_id: "AA",
      user_name: "u",
      user_display_name: "U",
      challenge: "AA",
      algorithms: [-7],
      exclude: [],
      user_verification: "preferred",
    });
  });
});

describe("bridge", () => {
  const win = { location: { origin: "https://example.com" } };
  const { port1 } = new MessageChannel();
  const request: PasskeyRequest = { kind: "get", options: { challenge: "AA", allow: [] } };
  const ok = { source: win, isTrusted: true, origin: "https://example.com", data: { riegel: "passkey", request }, ports: [port1] };
  test("takes trusted messages from this window with one reply port", () => {
    expect(acceptPageMessage(ok, win)).toEqual({ port: port1, request });
  });
  test("drops frames, synthesized events, other origins and stray messages", () => {
    expect(acceptPageMessage({ ...ok, source: {} }, win)).toBeNull();
    expect(acceptPageMessage({ ...ok, isTrusted: false }, win)).toBeNull();
    expect(acceptPageMessage({ ...ok, origin: "https://evil.example" }, win)).toBeNull();
    expect(acceptPageMessage({ ...ok, ports: [] }, win)).toBeNull();
    expect(acceptPageMessage({ ...ok, data: { riegel: "other", request } }, win)).toBeNull();
    expect(acceptPageMessage({ ...ok, data: null }, win)).toBeNull();
  });
});

describe("results", () => {
  const created = {
    entry: "e1",
    credential_id: "Y3JlZA",
    client_data_json: "Y2Q",
    attestation_object: "YXR0",
    authenticator_data: "YXV0aA",
    public_key: "c3BraQ",
    algorithm: -7,
  };

  test("a registration is a PublicKeyCredential with an attestation response", () => {
    const c = buildCreated(created, true, protos) as unknown as PublicKeyCredential & { response: AuthenticatorAttestationResponse };
    expect(c).toBeInstanceOf(FakeCredential);
    expect(c.response).toBeInstanceOf(FakeAttestation);
    expect(c.id).toBe("Y3JlZA");
    expect(new TextDecoder().decode(c.rawId)).toBe("cred");
    expect(c.type).toBe("public-key");
    expect(c.authenticatorAttachment).toBe("platform");
    expect(new TextDecoder().decode(c.response.clientDataJSON)).toBe("cd");
    expect(new TextDecoder().decode(c.response.attestationObject)).toBe("att");
    expect(new TextDecoder().decode(c.response.getAuthenticatorData())).toBe("auth");
    expect(new TextDecoder().decode(c.response.getPublicKey()!)).toBe("spki");
    expect(c.response.getPublicKeyAlgorithm()).toBe(-7);
    expect(c.response.getTransports()).toEqual(["internal"]);
    expect(c.getClientExtensionResults()).toEqual({ credProps: { rk: true } });
    expect(c.toJSON()).toEqual({
      id: "Y3JlZA",
      rawId: "Y3JlZA",
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: "Y2Q",
        attestationObject: "YXR0",
        authenticatorData: "YXV0aA",
        publicKey: "c3BraQ",
        publicKeyAlgorithm: -7,
        transports: ["internal"],
      },
      clientExtensionResults: { credProps: { rk: true } },
    });
    expect((buildCreated(created, false, protos) as PublicKeyCredential).getClientExtensionResults()).toEqual({});
  });

  test("a sign-in is a PublicKeyCredential with an assertion response", () => {
    const a = { credential_id: "Y3JlZA", client_data_json: "Y2Q", authenticator_data: "YXV0aA", signature: "c2ln", user_handle: "dXNlcg" };
    const c = buildAsserted(a, protos) as unknown as PublicKeyCredential & { response: AuthenticatorAssertionResponse };
    expect(c).toBeInstanceOf(FakeCredential);
    expect(c.response).toBeInstanceOf(FakeAssertion);
    expect(new TextDecoder().decode(c.response.signature)).toBe("sig");
    expect(new TextDecoder().decode(c.response.userHandle!)).toBe("user");
    expect(c.getClientExtensionResults()).toEqual({});
    expect(c.toJSON()).toEqual({
      id: "Y3JlZA",
      rawId: "Y3JlZA",
      type: "public-key",
      authenticatorAttachment: "platform",
      response: { clientDataJSON: "Y2Q", authenticatorData: "YXV0aA", signature: "c2ln", userHandle: "dXNlcg" },
      clientExtensionResults: {},
    });
  });
});
