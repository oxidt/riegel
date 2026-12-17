// Passkeys: the pure parts, shared by the page script (passkey-page.ts), the
// bridge (passkey-bridge.ts) and the background. No browser extension APIs
// here, so `bun test` can run them.
//
// The page script turns the page's WebAuthn options into a plain copy
// (binary values base64url), the background decides from it and talks to the
// native host, and the page script builds the credential from the host's
// answer. The page script holds no secrets and decides nothing.

/**
 * The COSE algorithms Riegel creates: ES256 and ML-DSA-44/65/87 (RFC 9964).
 * The host takes the first of the site's list it supports.
 */
export const SUPPORTED_ALGORITHMS = [-7, -48, -49, -50];

export type GetOptions = {
  rpId?: string;
  challenge: string;
  allow: string[];
  userVerification?: string;
  mediation?: string;
};

export type CreateOptions = {
  rpId?: string;
  user: { id: string; name: string; displayName: string };
  challenge: string;
  algorithms: number[];
  exclude: string[];
  attachment?: string;
  userVerification?: string;
  mediation?: string;
};

/** Page → bridge → background. Never carries an origin: that comes from the browser. */
export type PasskeyRequest = { kind: "get"; options: GetOptions } | { kind: "create"; options: CreateOptions };

/** The host's `passkey_get` answer (base64url). */
export type Asserted = {
  credential_id: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
  user_handle: string;
};

/** The host's `passkey_create` answer (base64url). */
export type Created = {
  entry: string;
  credential_id: string;
  client_data_json: string;
  attestation_object: string;
  authenticator_data: string;
  public_key: string;
  algorithm: number;
};

/** Background → bridge → page: how the request ends. */
export type PasskeyOutcome =
  | { type: "native" }
  | { type: "error"; name: string; message: string }
  | { type: "asserted"; result: Asserted }
  | { type: "created"; result: Created };

export function toB64url(src: BufferSource): string {
  const bytes = ArrayBuffer.isView(src)
    ? new Uint8Array(src.buffer, src.byteOffset, src.byteLength)
    : new Uint8Array(src);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64url(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

/** The plain copy of `navigator.credentials` options that leaves the page. Throws on malformed options. */
export function encodeRequest(
  kind: "get" | "create",
  options: CredentialRequestOptions | CredentialCreationOptions,
): PasskeyRequest {
  // `mediation` is on creation options too, newer than these DOM types.
  const mediation = (options as { mediation?: string }).mediation;
  if (kind === "get") {
    const pk = (options as CredentialRequestOptions).publicKey!;
    return {
      kind,
      options: {
        rpId: pk.rpId,
        challenge: toB64url(pk.challenge),
        allow: (pk.allowCredentials ?? []).map((c) => toB64url(c.id)),
        userVerification: pk.userVerification,
        mediation,
      },
    };
  }
  const pk = (options as CredentialCreationOptions).publicKey!;
  return {
    kind,
    options: {
      rpId: pk.rp.id,
      user: { id: toB64url(pk.user.id), name: String(pk.user.name), displayName: String(pk.user.displayName ?? "") },
      challenge: toB64url(pk.challenge),
      // Kept as the host reads them: integers only.
      algorithms: (pk.pubKeyCredParams ?? []).map((p) => Number(p.alg)).filter(Number.isInteger),
      exclude: (pk.excludeCredentials ?? []).map((c) => toB64url(c.id)),
      attachment: pk.authenticatorSelection?.authenticatorAttachment,
      userVerification: pk.authenticatorSelection?.userVerification,
      mediation,
    },
  };
}

/**
 * Requests the browser handles without asking: conditional mediation (not
 * supported in this build), and registrations Riegel can't serve (none of
 * the site's algorithms is one Riegel creates, or a security key asked for).
 */
export function goesNative(req: PasskeyRequest): boolean {
  if (req.options.mediation === "conditional") return true;
  if (req.kind === "create") {
    const { algorithms, attachment } = req.options;
    if (algorithms.length && !algorithms.some((a) => SUPPORTED_ALGORITHMS.includes(a))) return true;
    if (attachment === "cross-platform") return true;
  }
  return false;
}

/**
 * The page's origin for a passkey request, from the browser's sender info of
 * the bridge: top frame only, https (http only for localhost). Anything in
 * the message itself is ignored.
 */
export function senderOrigin(sender: { frameId?: number; origin?: string; tab?: { url?: string } }): string | null {
  if (sender.frameId !== 0 || !sender.tab) return null;
  try {
    const origin = sender.origin ?? new URL(sender.tab.url ?? "").origin;
    const url = new URL(origin);
    const ok = url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "localhost");
    return ok && url.origin === origin ? origin : null;
  } catch {
    return null;
  }
}

function verification(v: string | undefined): "required" | "preferred" | "discouraged" {
  return v === "required" || v === "discouraged" ? v : "preferred";
}

/** The rp id: the one the site gave, else the page's host. The host checks it against the origin. */
export function rpIdOf(req: PasskeyRequest, origin: string): string {
  return req.options.rpId ?? new URL(origin).hostname;
}

export function matchArgs(req: { kind: "get"; options: GetOptions }, origin: string) {
  return { origin, rp_id: rpIdOf(req, origin), allow: req.options.allow };
}

export function getArgs(req: { kind: "get"; options: GetOptions }, origin: string, entry: string) {
  return {
    origin,
    rp_id: rpIdOf(req, origin),
    challenge: req.options.challenge,
    entry,
    user_verification: verification(req.options.userVerification),
  };
}

export function createArgs(req: { kind: "create"; options: CreateOptions }, origin: string) {
  const o = req.options;
  return {
    origin,
    rp_id: rpIdOf(req, origin),
    user_id: o.user.id,
    user_name: o.user.name,
    user_display_name: o.user.displayName,
    challenge: o.challenge,
    algorithms: o.algorithms,
    exclude: o.exclude,
    user_verification: verification(o.userVerification),
  };
}

/** How a host refusal (`code`) ends the request; `null`: show the error in the frame. */
export function refusalOutcome(code: string | undefined): PasskeyOutcome | null {
  switch (code) {
    case "excluded":
      return { type: "error", name: "InvalidStateError", message: "The authenticator already holds a credential for this account." };
    case "uv_unavailable":
    case "unsupported_algorithm":
      return { type: "native" };
    default:
      return null;
  }
}

/**
 * Whether the bridge takes a message from the page: posted by this window's
 * own scripts (not a frame, not synthesized), same origin, with one reply port.
 */
export function acceptPageMessage(
  e: { source: unknown; isTrusted: boolean; origin: string; data: unknown; ports: readonly MessagePort[] },
  win: { location: { origin: string } },
): { port: MessagePort; request: PasskeyRequest } | null {
  const data = e.data as { riegel?: string; request?: PasskeyRequest } | null;
  if (e.source !== win || !e.isTrusted || e.origin !== win.location.origin) return null;
  if (data?.riegel !== "passkey" || !data.request || e.ports.length !== 1) return null;
  return { port: e.ports[0], request: data.request };
}

/** The page's own prototypes, so the results pass `instanceof`. */
export type Prototypes = { credential: object; attestation: object; assertion: object };

// Fields become own properties before the prototype is set: the real
// prototypes have getter-only accessors that would make assignment throw.
function credential(id: string, response: object, responseJSON: object, extensions: object, protos: Prototypes) {
  const json = {
    id,
    rawId: id,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: responseJSON,
    clientExtensionResults: extensions,
  };
  return Object.setPrototypeOf(
    {
      id,
      rawId: fromB64url(id),
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => structuredClone(extensions),
      toJSON: () => structuredClone(json),
    },
    protos.credential,
  ) as PublicKeyCredential;
}

/** The registration result; `credProps`: the site asked for that extension. */
export function buildCreated(r: Created, credProps: boolean, protos: Prototypes): PublicKeyCredential {
  const response = Object.setPrototypeOf(
    {
      clientDataJSON: fromB64url(r.client_data_json),
      attestationObject: fromB64url(r.attestation_object),
      getAuthenticatorData: () => fromB64url(r.authenticator_data),
      getPublicKey: () => fromB64url(r.public_key),
      getPublicKeyAlgorithm: () => r.algorithm,
      getTransports: () => ["internal"],
    },
    protos.attestation,
  );
  const json = {
    clientDataJSON: r.client_data_json,
    attestationObject: r.attestation_object,
    authenticatorData: r.authenticator_data,
    publicKey: r.public_key,
    publicKeyAlgorithm: r.algorithm,
    transports: ["internal"],
  };
  return credential(r.credential_id, response, json, credProps ? { credProps: { rk: true } } : {}, protos);
}

export function buildAsserted(r: Asserted, protos: Prototypes): PublicKeyCredential {
  const response = Object.setPrototypeOf(
    {
      clientDataJSON: fromB64url(r.client_data_json),
      authenticatorData: fromB64url(r.authenticator_data),
      signature: fromB64url(r.signature),
      userHandle: fromB64url(r.user_handle),
    },
    protos.assertion,
  );
  const json = {
    clientDataJSON: r.client_data_json,
    authenticatorData: r.authenticator_data,
    signature: r.signature,
    userHandle: r.user_handle,
  };
  return credential(r.credential_id, response, json, {}, protos);
}
