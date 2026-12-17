// Owns the native messaging port to the `riegel` host. Only extension pages (the
// popup and the in-page menu iframe) may ask for anything; content scripts,
// which run in the page's process, can't. The passkey bridge can only hand
// over the page's WebAuthn request; it gets back the browser's turn or the
// result the user chose in the passkey frame.
import { fillForm, fillOtp } from "./fill";
import {
  type Asserted,
  type Created,
  createArgs,
  getArgs,
  goesNative,
  matchArgs,
  type PasskeyOutcome,
  type PasskeyRequest,
  refusalOutcome,
  rpIdOf,
  senderOrigin,
} from "./passkey";
import type {
  Match,
  MenuRequest,
  MenuState,
  PasskeyMatch,
  PasskeyState,
  PopupRequest,
  Reply,
  Status,
  ToBridge,
  ToContent,
} from "./protocol";

const MENU_URL = chrome.runtime.getURL("menu.html");

const HOST = "com.oxidt.riegel";

let port: chrome.runtime.Port | null = null;
let nextId = 1;
const pending = new Map<number, (reply: Reply) => void>();

function connect(): chrome.runtime.Port {
  if (port) return port;
  const p = chrome.runtime.connectNative(HOST);
  p.onMessage.addListener((msg: ({ id: number } & Reply) | { event: "locked" }) => {
    if ("event" in msg) {
      notifyLocked();
      return;
    }
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  p.onDisconnect.addListener(() => {
    const error = chrome.runtime.lastError?.message ?? "native host disconnected";
    for (const resolve of pending.values()) resolve({ ok: false, error });
    pending.clear();
    port = null;
    notifyLocked();
  });
  port = p;
  return p;
}

function host<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, (r) =>
      r.ok ? resolve(r.result as T) : reject(Object.assign(new Error(r.error), { code: r.code })),
    );
    connect().postMessage({ id, cmd, ...args });
  });
}

async function tabUrl(tabId: number): Promise<string> {
  const tab = await chrome.tabs.get(tabId);
  if (!tab.url?.startsWith("https://") && !tab.url?.startsWith("http://")) {
    throw new Error("not a web page");
  }
  return tab.url;
}

// After a cancelled/failed Touch ID prompt, automatic prompts pause so the
// user can reach the password field instead of being re-prompted on every open.
const AUTO_PROMPT_BACKOFF_MS = 60_000;
let lastBiometricFailure = 0;

function notifyLocked() {
  lastBiometricFailure = Date.now();
  // There may be no open extension views.
  chrome.runtime.sendMessage({ event: "locked" }).catch(() => {});
}

async function unlockBiometric(auto: boolean): Promise<unknown> {
  if (auto && Date.now() - lastBiometricFailure < AUTO_PROMPT_BACKOFF_MS) throw new Error("auto-prompt paused");
  try {
    return await host("unlock_biometric");
  } catch (e) {
    lastBiometricFailure = Date.now();
    throw e;
  }
}

function otpCode(entry: string, url: string) {
  return host<{ code: string }>("otp", { entry, url }).then((r) => r.code);
}

function credentials(entry: string, url: string) {
  return host<{ username: string; password: string }>("credentials", { entry, url });
}

async function handle(req: PopupRequest): Promise<unknown> {
  switch (req.cmd) {
    case "status":
      return host(req.cmd);
    case "lock":
      await host(req.cmd);
      notifyLocked();
      return;
    case "unlock_biometric":
      return unlockBiometric(req.auto ?? false);
    case "unlock_yubikey":
      return host("unlock_yubikey");
    case "unlock":
      return host("unlock", { password: req.password });
    case "generate":
      return host("generate");
    case "login_list":
    case "save_login": {
      const origin = new URL(await tabUrl(req.tabId)).origin;
      if (origin !== req.origin) throw new Error("The site changed. Reopen Riegel.");
      if (req.cmd === "login_list") return host(req.cmd, { origin });
      const { revision, entry, username, password } = req;
      return host(req.cmd, { origin, revision, entry, username, password });
    }
    case "fill": {
      // The host checks the entry against the tab's real URL in the same
      // vault read that returns the password.
      const creds = await credentials(req.id, await tabUrl(req.tabId));
      await chrome.scripting.executeScript({
        target: { tabId: req.tabId },
        func: fillForm,
        args: [creds.username, creds.password],
      });
      return {};
    }
    case "fill_otp": {
      const code = await otpCode(req.id, await tabUrl(req.tabId));
      await chrome.scripting.executeScript({ target: { tabId: req.tabId }, func: fillOtp, args: [code] });
      return {};
    }
  }
  throw new Error("Unknown popup command. Reload the Riegel extension.");
}

// The "locked" hint shows once per tab, then stays quiet for a while
// instead of popping up under every login field.
const LOCKED_HINT_QUIET_MS = 10 * 60_000;
const lockedHintShown = new Map<number, number>();
chrome.tabs.onRemoved.addListener((tabId) => lockedHintShown.delete(tabId));

// Menu iframe requests. The page URL always comes from `sender.tab`.
async function handleMenu(req: MenuRequest, tab: chrome.tabs.Tab): Promise<unknown> {
  const url = tab.url ?? "";
  if (!url.startsWith("https://") && !url.startsWith("http://")) throw new Error("not a web page");
  const toPage = (msg: ToContent) => chrome.tabs.sendMessage(tab.id!, msg, { frameId: 0 });
  switch (req.cmd) {
    case "menu_state": {
      const status = await host<{ unlocked: boolean; biometric: string | null; yubikey: boolean }>("status");
      if (!status.unlocked) {
        // Nothing to offer but a hint: show it once, then stay quiet.
        if (!status.biometric && !status.yubikey) {
          const shown = lockedHintShown.get(tab.id!) ?? 0;
          if (Date.now() - shown < LOCKED_HINT_QUIET_MS) {
            return { locked: true, biometric: null, yubikey: false, quiet: true } satisfies MenuState;
          }
          lockedHintShown.set(tab.id!, Date.now());
        }
        return { locked: true, biometric: status.biometric, yubikey: status.yubikey } satisfies MenuState;
      }
      return { locked: false, matches: await host<Match[]>("match", { url }) } satisfies MenuState;
    }
    case "menu_unlock":
      return req.method === "yubikey" ? host("unlock_yubikey") : unlockBiometric(false);
    case "menu_fill": {
      const creds = await credentials(req.id, url);
      return toPage({ type: "fill", origin: new URL(url).origin, ...creds });
    }
    case "menu_fill_otp": {
      const code = await otpCode(req.id, url);
      return toPage({ type: "fill_otp", origin: new URL(url).origin, code });
    }
    case "menu_resize":
      return toPage({ type: "resize", height: req.height });
    case "menu_close":
      return toPage({ type: "close" });
    case "menu_passkey_state":
    case "menu_passkey_get":
    case "menu_passkey_create":
    case "menu_passkey_browser":
    case "menu_passkey_cancel":
    case "menu_passkey_resize":
      return handlePasskeyMenu(req, tab.id!);
  }
}

// Passkey requests from the bridge (passkey-bridge.ts), at most one per tab.
// The page's origin is the browser's sender info of the bridge's port, never
// anything in the message; the host checks it against the rp id. The host
// signs or creates only after a click in the passkey frame (an extension
// page), and only for the tab's pending request.
type PendingPasskey = { tabId: number; port: chrome.runtime.Port; origin: string; request: PasskeyRequest; matches?: PasskeyMatch[] };
const passkeyRequests = new Map<number, PendingPasskey>();
const NATIVE: PasskeyOutcome = { type: "native" };
const NOT_ALLOWED: PasskeyOutcome = { type: "error", name: "NotAllowedError", message: "The operation either timed out or was not allowed." };

function settle(p: PendingPasskey, outcome: PasskeyOutcome) {
  if (passkeyRequests.get(p.tabId) === p) passkeyRequests.delete(p.tabId);
  try {
    p.port.postMessage(outcome);
  } catch {
    // The page is gone or gave up.
  }
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== "passkey" || port.sender?.id !== chrome.runtime.id) return;
  const origin = senderOrigin(port.sender);
  const tabId = port.sender.tab?.id;
  let started = false;
  port.onMessage.addListener((request: PasskeyRequest) => {
    if (started) return;
    started = true;
    if (!origin || tabId === undefined) return port.postMessage(NATIVE);
    const p: PendingPasskey = { tabId, port, origin, request };
    const before = passkeyRequests.get(tabId);
    if (before) settle(before, NOT_ALLOWED);
    passkeyRequests.set(tabId, p);
    startPasskey(p).catch(() => settle(p, NATIVE));
  });
  port.onDisconnect.addListener(() => {
    if (tabId !== undefined && passkeyRequests.get(tabId)?.port === port) passkeyRequests.delete(tabId);
  });
});

// Hands the request to the browser unless Riegel can serve it: a vault, and
// for a sign-in a passkey for the site (asked once unlocked).
async function startPasskey(p: PendingPasskey) {
  if (goesNative(p.request)) return settle(p, NATIVE);
  const status = await host<Status>("status");
  if (!status.vault_exists) return settle(p, NATIVE);
  if (status.unlocked && p.request.kind === "get") {
    p.matches = await host<PasskeyMatch[]>("passkey_match", matchArgs(p.request, p.origin));
    if (!p.matches.length) return settle(p, NATIVE);
  }
  if (passkeyRequests.get(p.tabId) === p) p.port.postMessage({ type: "show" } satisfies ToBridge);
}

// Ends the request with what the host answered; a refusal the page should
// see, or one the browser can serve, ends it too; other errors go to the frame.
async function release(p: PendingPasskey, work: Promise<PasskeyOutcome>) {
  try {
    settle(p, await work);
  } catch (e) {
    const outcome = refusalOutcome((e as { code?: string }).code);
    if (!outcome) throw e;
    settle(p, outcome);
  }
  return {};
}

async function handlePasskeyMenu(req: MenuRequest, tabId: number): Promise<unknown> {
  const p = passkeyRequests.get(tabId);
  if (!p) throw new Error("no passkey request in this tab");
  const rpId = rpIdOf(p.request, p.origin);
  switch (req.cmd) {
    case "menu_passkey_state": {
      const status = await host<Status>("status");
      if (!status.unlocked) {
        return { locked: true, biometric: status.biometric, yubikey: status.yubikey } satisfies PasskeyState;
      }
      if (p.request.kind === "create") {
        const userName = p.request.options.user.name;
        return { locked: false, kind: "create", rpId, userName, vault: status.vault } satisfies PasskeyState;
      }
      try {
        p.matches ??= await host<PasskeyMatch[]>("passkey_match", matchArgs(p.request, p.origin));
      } catch {
        p.matches = [];
      }
      if (!p.matches.length) {
        settle(p, NATIVE);
        return { done: true } satisfies PasskeyState;
      }
      return { locked: false, kind: "get", rpId, matches: p.matches } satisfies PasskeyState;
    }
    case "menu_passkey_get": {
      const request = p.request;
      if (request.kind !== "get" || !p.matches?.some((m) => m.entry === req.entry)) throw new Error("not offered here");
      const args = getArgs(request, p.origin, req.entry);
      return release(p, host<Asserted>("passkey_get", args).then((result) => ({ type: "asserted", result })));
    }
    case "menu_passkey_create": {
      if (p.request.kind !== "create") throw new Error("not a registration");
      const args = createArgs(p.request, p.origin);
      return release(p, host<Created>("passkey_create", args).then((result) => ({ type: "created", result })));
    }
    case "menu_passkey_browser":
      return settle(p, NATIVE);
    case "menu_passkey_cancel":
      return settle(p, NOT_ALLOWED);
    case "menu_passkey_resize":
      return p.port.postMessage({ type: "resize", height: req.height } satisfies ToBridge);
  }
}

chrome.runtime.onMessage.addListener((req: PopupRequest | MenuRequest, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return;
  let work: Promise<unknown>;
  if (sender.tab && sender.url?.startsWith(MENU_URL) && req.cmd.startsWith("menu_")) {
    work = handleMenu(req as MenuRequest, sender.tab);
  } else if (sender.url?.startsWith(chrome.runtime.getURL("popup.html"))) {
    work = handle(req as PopupRequest);
  } else {
    return; // content scripts and anything else get nothing
  }
  work.then(
    (result) => sendResponse({ ok: true, result } satisfies Reply),
    (e: Error) => sendResponse({ ok: false, error: e.message } satisfies Reply),
  );
  return true;
});
