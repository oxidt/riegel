// End to end: the extension's passkey code against the real debug `riegel`
// native host (over its stdio framing) and an independent relying party
// (@simplewebauthn/server). The host runs in a temporary config dir with no
// Touch ID (RIEGEL_DEV_NO_HARDWARE), so nobody is verified: UV = 0 under
// "preferred", a refusal under "required". scripts/check.sh builds the host
// and passes its path in RIEGEL_BIN.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import {
  type Asserted,
  buildAsserted,
  buildCreated,
  type Created,
  createArgs,
  encodeRequest,
  fromB64url,
  getArgs,
  goesNative,
  matchArgs,
  type PasskeyRequest,
  refusalOutcome,
  senderOrigin,
} from "../src/passkey";

const bin = process.env.RIEGEL_BIN;
if (!bin) throw new Error("set RIEGEL_BIN to a debug build of riegel (scripts/check.sh does)");

const RP_ID = "example.com";
const PAGE = "https://login.example.com/signin";
const PASSWORD = "correct horse battery staple";
const protos = { credential: class {}.prototype, attestation: class {}.prototype, assertion: class {}.prototype };

type HostReply = { id: number; ok: boolean; result?: unknown; error?: string; code?: string };

/** The host as the browser runs it: framed JSON over stdio. */
class Host {
  private proc: ReturnType<typeof Bun.spawn<"pipe", "pipe", "inherit">>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = new Uint8Array(0);
  private nextId = 1;

  constructor(env: Record<string, string>) {
    this.proc = Bun.spawn([bin!, "chrome-extension://dfmemlolfhlgpnibineoehdajbbfdjgj/"], {
      env: { ...env, RIEGEL_ALLOW_ANY_CALLER: "1" },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "inherit",
    });
    this.reader = this.proc.stdout.getReader();
  }

  private async read(n: number): Promise<Uint8Array> {
    while (this.buf.length < n) {
      const { value, done } = await this.reader.read();
      if (done) throw new Error("host closed stdout");
      const next = new Uint8Array(this.buf.length + value.length);
      next.set(this.buf);
      next.set(value, this.buf.length);
      this.buf = next;
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }

  async readFrame(): Promise<HostReply | { event: "locked" }> {
    const n = new DataView((await this.read(4)).buffer).getUint32(0, true);
    return JSON.parse(new TextDecoder().decode(await this.read(n)));
  }

  async send(cmd: string, args: Record<string, unknown> = {}): Promise<HostReply> {
    const id = this.nextId++;
    const body = new TextEncoder().encode(JSON.stringify({ id, cmd, ...args }));
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, body.length, true); // native endian: little on macOS, Windows, Linux
    this.proc.stdin.write(len);
    this.proc.stdin.write(body);
    await this.proc.stdin.flush();
    const reply = await this.readFrame();
    if ("event" in reply) throw new Error("unexpected lock notification");
    expect(reply.id).toBe(id);
    return reply;
  }

  async ok<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    const r = await this.send(cmd, args);
    if (!r.ok) throw new Error(`${cmd}: ${r.error}`);
    return r.result as T;
  }

  async close() {
    await this.proc.stdin.end();
    expect(await this.proc.exited).toBe(0);
  }
}

let dir: string;
let host: Host;
// What the background takes from the browser's sender info of the bridge.
const origin = senderOrigin({ frameId: 0, origin: new URL(PAGE).origin, tab: { url: PAGE } })!;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "riegel-e2e-"));
  const env = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", RIEGEL_CONFIG_DIR: dir, RIEGEL_DEV_NO_HARDWARE: "1" };
  const init = Bun.spawnSync([bin, "init"], { env: { ...env, RIEGEL_PASSWORD: PASSWORD }, stderr: "pipe" });
  if (init.exitCode !== 0) throw new Error(`riegel init: ${init.stderr}`);
  host = new Host(env);
  expect(await host.ok("status")).toMatchObject({ vault_exists: true, unlocked: false, biometric: null });
  await host.ok("unlock", { password: PASSWORD });
});

afterAll(async () => {
  await host?.close();
  rmSync(dir, { recursive: true, force: true });
});

/** The page's call as the bridge hands it to the background (a JSON copy). */
function fromPage(kind: "create" | "get", options: CredentialCreationOptions | CredentialRequestOptions): PasskeyRequest {
  return JSON.parse(JSON.stringify(encodeRequest(kind, options)));
}

async function creationOptions(
  userVerification: UserVerificationRequirement,
  exclude: string[] = [],
  algorithms: number[] = [-7, -257],
) {
  const json = await generateRegistrationOptions({
    rpName: "Example",
    rpID: RP_ID,
    userName: "octocat",
    userDisplayName: "Octo Cat",
    attestationType: "none",
    supportedAlgorithmIDs: algorithms,
    excludeCredentials: exclude.map((id) => ({ id })),
    authenticatorSelection: { residentKey: "required", userVerification },
  });
  // What the page passes to navigator.credentials.create (binary as buffers).
  const options: CredentialCreationOptions = {
    publicKey: {
      ...json,
      challenge: fromB64url(json.challenge),
      user: { ...json.user, id: fromB64url(json.user.id) },
      excludeCredentials: json.excludeCredentials?.map((c) => ({ type: "public-key", id: fromB64url(c.id) })),
    } as PublicKeyCredentialCreationOptions,
  };
  const req = fromPage("create", options);
  if (req.kind !== "create") throw new Error("kind");
  return { json, req };
}

async function requestOptions(userVerification: UserVerificationRequirement, allow: string[]) {
  const json = await generateAuthenticationOptions({ rpID: RP_ID, userVerification, allowCredentials: allow.map((id) => ({ id })) });
  const options: CredentialRequestOptions = {
    publicKey: {
      ...json,
      challenge: fromB64url(json.challenge),
      allowCredentials: json.allowCredentials?.map((c) => ({ type: "public-key", id: fromB64url(c.id) })),
    } as PublicKeyCredentialRequestOptions,
  };
  const req = fromPage("get", options);
  if (req.kind !== "get") throw new Error("kind");
  return { json, req };
}

test("register, then sign in, verified by an independent relying party", async () => {
  // Registration.
  const reg = await creationOptions("preferred");
  expect(goesNative(reg.req)).toBe(false);
  const created = await host.ok<Created>("passkey_create", createArgs(reg.req, origin));
  const credential = buildCreated(created, false, protos).toJSON();
  const registered = await verifyRegistrationResponse({
    response: credential,
    expectedChallenge: reg.json.challenge,
    expectedOrigin: origin,
    expectedRPID: RP_ID,
    requireUserVerification: false,
    supportedAlgorithmIDs: [-7],
  });
  expect(registered.verified).toBe(true);
  const info = registered.registrationInfo!;
  expect(info.userVerified).toBe(false); // no biometrics: UV = 0
  expect(info.credential.id).toBe(created.credential_id);
  expect(info.origin).toBe("https://login.example.com");

  // The new entry has only a passkey: no password match, but a passkey match.
  expect(await host.ok("match", { url: PAGE })).toEqual([]);

  // Sign-in, as the background does it after the click in the frame.
  const auth = await requestOptions("preferred", [created.credential_id]);
  const matches = await host.ok<{ entry: string; name: string; user_name: string }[]>("passkey_match", matchArgs(auth.req, origin));
  expect(matches).toEqual([{ entry: created.entry, name: RP_ID, user_name: "octocat" }]);
  const asserted = await host.ok<Asserted>("passkey_get", getArgs(auth.req, origin, matches[0].entry));
  const verified = await verifyAuthenticationResponse({
    response: buildAsserted(asserted, protos).toJSON(),
    expectedChallenge: auth.json.challenge,
    expectedOrigin: origin,
    expectedRPID: RP_ID,
    credential: { id: info.credential.id, publicKey: info.credential.publicKey, counter: 0 },
    requireUserVerification: false,
  });
  expect(verified.verified).toBe(true);
  expect(verified.authenticationInfo.userVerified).toBe(false);

  // Without the site's own rp id in the options, the default is the page's
  // host, which has no passkey here.
  const bare = await requestOptions("preferred", []);
  delete bare.req.options.rpId;
  expect(await host.ok("passkey_match", matchArgs(bare.req, origin))).toEqual([]);

  // The same credential again: the site gets InvalidStateError.
  const again = await creationOptions("preferred", [created.credential_id]);
  const excluded = await host.send("passkey_create", createArgs(again.req, origin));
  expect(excluded.ok).toBe(false);
  expect(refusalOutcome(excluded.code)).toMatchObject({ type: "error", name: "InvalidStateError" });
});

test("a site that prefers ML-DSA gets an ML-DSA-65 passkey", async () => {
  // No relying party here verifies ML-DSA; oxidt-auth does (riegel-rp-test).
  const reg = await creationOptions("preferred", [], [-49, -7]);
  expect(goesNative(reg.req)).toBe(false);
  const created = await host.ok<Created>("passkey_create", createArgs(reg.req, origin));
  expect(created.algorithm).toBe(-49);
  const credential = buildCreated(created, false, protos);
  expect(credential.response.getPublicKeyAlgorithm()).toBe(-49);
  // SubjectPublicKeyInfo: 22 bytes of DER around the 1952-byte key.
  expect(credential.response.getPublicKey().byteLength).toBe(1952 + 22);
  const auth = await requestOptions("preferred", [created.credential_id]);
  const matches = await host.ok<{ entry: string }[]>("passkey_match", matchArgs(auth.req, origin));
  const asserted = await host.ok<Asserted>("passkey_get", getArgs(auth.req, origin, matches[0].entry));
  expect(fromB64url(asserted.signature).byteLength).toBe(3309);
});

test("required user verification without biometrics: refused, the browser takes over", async () => {
  const reg = await creationOptions("required");
  const refused = await host.send("passkey_create", createArgs(reg.req, origin));
  expect(refused).toMatchObject({ ok: false, code: "uv_unavailable" });
  expect(refusalOutcome(refused.code)).toEqual({ type: "native" });

  const preferred = await host.ok<Created>("passkey_create", createArgs((await creationOptions("preferred")).req, origin));
  const auth = await requestOptions("required", [preferred.credential_id]);
  const refused2 = await host.send("passkey_get", getArgs(auth.req, origin, preferred.entry));
  expect(refused2).toMatchObject({ ok: false, code: "uv_unavailable" });
  expect(refusalOutcome(refused2.code)).toEqual({ type: "native" });
});

test("another site's origin gets nothing", async () => {
  const auth = await requestOptions("preferred", []);
  const evil = senderOrigin({ frameId: 0, origin: "https://evil.example", tab: { url: "https://evil.example/" } })!;
  const r = await host.send("passkey_match", matchArgs(auth.req, evil));
  expect(r.ok).toBe(false);
});

test("popup saves a generated login and updates only the selected account", async () => {
  const origin = "https://shop.example.org";
  const list = () => host.ok<{ matches: { id: string; username: string }[]; revision: string }>("login_list", { origin });
  const { password } = await host.ok<{ password: string }>("generate");
  expect(password).toHaveLength(20);
  const draft = { origin, username: "test", password, revision: (await list()).revision };
  const { id } = await host.ok<{ id: string }>("save_login", draft);
  const saved = await list();
  expect(saved.matches).toMatchObject([{ id, username: "test" }]);
  expect(await host.ok("match", { url: "https://other.shop.example.org" })).toEqual([]);
  const update = { ...draft, revision: saved.revision, entry: id, password: "changed" };
  for (const invalid of [
    { ...update, entry: undefined },
    { ...update, username: "different" },
    { ...update, origin: "https://elsewhere.example.org" },
    { ...update, origin: "http://shop.example.org" },
    { ...update, password: "" },
    { ...update, revision: draft.revision },
  ]) expect((await host.send("save_login", invalid)).ok).toBe(false);
  await host.ok("save_login", update);
  expect(await host.ok("credentials", { url: origin, entry: id })).toEqual({ username: "test", password: "changed" });
  expect((await list()).matches).toHaveLength(1);
});

test("Lock Riegel closes all connected hosts, but unlocking stays local", async () => {
  const other = new Host({ RIEGEL_CONFIG_DIR: dir, RIEGEL_DEV_NO_HARDWARE: "1" });
  try {
    await other.ok("unlock", { password: PASSWORD });
    await host.ok("lock");
    expect(await other.readFrame()).toEqual({ event: "locked" });
    expect(await other.ok("status")).toMatchObject({ unlocked: false });
    await other.ok("unlock", { password: PASSWORD });
    expect(await host.ok("status")).toMatchObject({ unlocked: false });
    await host.ok("lock"); // even a locked browser can lock the others
    expect(await other.readFrame()).toEqual({ event: "locked" });
  } finally {
    await other.close();
  }
});
