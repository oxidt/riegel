// Runs in the page's own world (top frame, document_start) and takes over
// navigator.credentials.create/get. It holds no secrets and decides nothing:
// it hands a plain copy of the options to the bridge (passkey-bridge.ts),
// then either calls the browser's own function with the original options or
// builds the credential from the answer. Whatever a page does to this script
// it could do by calling navigator.credentials itself.
import { buildAsserted, buildCreated, encodeRequest, type PasskeyOutcome, type PasskeyRequest } from "./passkey";

const container = navigator.credentials;
const nativeCreate = container.create;
const nativeGet = container.get;
// Saved before page scripts run.
const Exception = DOMException;
const protos = {
  credential: PublicKeyCredential.prototype,
  attestation: AuthenticatorAttestationResponse.prototype,
  assertion: AuthenticatorAssertionResponse.prototype,
};

function ask(request: PasskeyRequest, signal?: AbortSignal | null): Promise<PasskeyOutcome> {
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const abort = () => {
      channel.port1.postMessage({ type: "abort" });
      channel.port1.close();
      reject(signal?.reason ?? new Exception("The operation was aborted.", "AbortError"));
    };
    if (signal?.aborted) return abort();
    signal?.addEventListener("abort", abort, { once: true });
    channel.port1.onmessage = (e) => {
      signal?.removeEventListener("abort", abort);
      channel.port1.close();
      resolve(e.data);
    };
    window.postMessage({ riegel: "passkey", request }, location.origin, [channel.port2]);
  });
}

// The browser refuses WebAuthn in a document without focus. A click in
// Riegel's frame leaves the focus in that frame, which is gone by now: take
// it back. In a tab in the background, wait until the user comes back.
function focused(): Promise<void> {
  if (!document.hasFocus()) window.focus();
  if (document.hasFocus()) return Promise.resolve();
  return new Promise((resolve) => window.addEventListener("focus", () => resolve(), { once: true }));
}

function intercept<O extends CredentialCreationOptions | CredentialRequestOptions>(
  kind: "create" | "get",
  native: (this: CredentialsContainer, options?: O) => Promise<Credential | null>,
) {
  return function (this: CredentialsContainer, options?: O): Promise<Credential | null> {
    const browser = () => native.call(this, options);
    if (!options?.publicKey) return browser();
    let request: PasskeyRequest;
    try {
      request = encodeRequest(kind, options);
    } catch {
      return browser(); // malformed: the browser reports it
    }
    return ask(request, options.signal).then((outcome) => {
      switch (outcome.type) {
        case "native":
          return focused().then(browser);
        case "error":
          throw new Exception(outcome.message, outcome.name);
        case "created": {
          const credProps = !!(options as CredentialCreationOptions).publicKey?.extensions?.credProps;
          return buildCreated(outcome.result, credProps, protos);
        }
        case "asserted":
          return buildAsserted(outcome.result, protos);
      }
    });
  };
}

container.create = intercept<CredentialCreationOptions>("create", nativeCreate);
container.get = intercept<CredentialRequestOptions>("get", nativeGet);
