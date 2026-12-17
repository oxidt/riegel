// Messages between the popup, the in-page menu iframe, the content script
// and the background service worker.

/** `vault`: name of the active vault (switch it in the app or with `riegel vault use`). */
export type Status = { vault_exists: boolean; unlocked: boolean; biometric: string | null; yubikey: boolean; vault: string };
export type Match = { id: string; name: string; username: string; otp: boolean };

export type PopupRequest =
  | { cmd: "status" }
  | { cmd: "unlock"; password: string }
  | { cmd: "unlock_biometric"; auto?: boolean }
  | { cmd: "unlock_yubikey" }
  | { cmd: "lock" }
  | { cmd: "login_list"; tabId: number; origin: string }
  | { cmd: "generate" }
  | { cmd: "save_login"; tabId: number; origin: string; revision: string; entry?: string; username: string; password: string }
  | { cmd: "fill"; tabId: number; id: string }
  | { cmd: "fill_otp"; tabId: number; id: string };

/// From the extension-owned menu iframe (menu.html) inside a page.
export type MenuRequest =
  | { cmd: "menu_state" }
  | { cmd: "menu_fill_otp"; id: string }
  | { cmd: "menu_unlock"; method: "biometric" | "yubikey" }
  | { cmd: "menu_fill"; id: string }
  | { cmd: "menu_resize"; height: number }
  | { cmd: "menu_close" }
  // From the passkey frame (menu.html?mode=passkey), for the tab's pending request.
  | { cmd: "menu_passkey_state" }
  | { cmd: "menu_passkey_get"; entry: string }
  | { cmd: "menu_passkey_create" }
  | { cmd: "menu_passkey_browser" }
  | { cmd: "menu_passkey_cancel" }
  | { cmd: "menu_passkey_resize"; height: number };

export type MenuState =
  /** `quiet`: the locked hint was shown recently, so show nothing. */
  | { locked: true; biometric: string | null; yubikey: boolean; quiet?: boolean }
  | { locked: false; matches: Match[] };

export type PasskeyMatch = { entry: string; name: string; user_name: string };

export type PasskeyState =
  | { locked: true; biometric: string | null; yubikey: boolean }
  | { locked: false; kind: "get"; rpId: string; matches: PasskeyMatch[] }
  | { locked: false; kind: "create"; rpId: string; userName: string; vault: string }
  /** Handed back to the browser meanwhile: nothing to show. */
  | { done: true };

/// Background → passkey bridge, besides the outcome (`PasskeyOutcome`).
export type ToBridge = { type: "show" } | { type: "resize"; height: number };

/// Background → content script (top frame).
export type ToContent =
  | { type: "fill"; origin: string; username: string; password: string }
  | { type: "fill_otp"; origin: string; code: string }
  | { type: "resize"; height: number }
  | { type: "close" };

export type Reply<T = unknown> = { ok: true; result: T } | { ok: false; error: string; code?: string };
