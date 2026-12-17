// The inline menu, running as an extension page inside an iframe the content
// script places under a login field. The page can't script it, and only
// clicks made while it's actually visible count (IntersectionObserver v2), so
// a page can't hide it and trick the user into clicking through it.
//
// With `mode=passkey` the passkey bridge shows it for the tab's pending
// WebAuthn request: pick a passkey, or confirm saving a new one.
import type { MenuRequest, MenuState, PasskeyState, Reply } from "./protocol";

const app = document.getElementById("app")!;
let visible = false;
let closed = false;
chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === chrome.runtime.id && message?.event === "locked") {
    closed = true;
    app.replaceChildren();
    send({ cmd: mode === "passkey" ? "menu_passkey_cancel" : "menu_close" }).catch(() => {});
  }
});
const HINT_MS = 4000;
const mode = new URLSearchParams(location.search).get("mode");
// Opened under a 2FA code field: offer codes instead of logins.
const otpMode = mode === "otp";

new IntersectionObserver(
  (entries) => {
    visible = (entries.at(-1) as IntersectionObserverEntry & { isVisible?: boolean }).isVisible ?? false;
  },
  { trackVisibility: true, delay: 100 } as IntersectionObserverInit,
).observe(app);

async function send<T>(req: MenuRequest): Promise<T> {
  const reply: Reply<T> = await chrome.runtime.sendMessage(req);
  if (!reply.ok) throw new Error(reply.error);
  return reply.result;
}

function render(...nodes: Node[]) {
  if (closed) return;
  app.replaceChildren(...nodes);
  const height = document.body.scrollHeight;
  send(mode === "passkey" ? { cmd: "menu_passkey_resize", height } : { cmd: "menu_resize", height }).catch(() => {});
}

function item(title: string, subtitle: string, onClick: () => void): HTMLButtonElement {
  const b = document.createElement("button");
  const strong = document.createElement("strong");
  strong.textContent = title;
  const span = document.createElement("span");
  span.textContent = subtitle;
  b.append(strong, span);
  b.addEventListener("click", (e) => {
    if (e.isTrusted && visible) onClick();
  });
  return b;
}

function note(text: string): HTMLParagraphElement {
  const p = document.createElement("p");
  p.textContent = text;
  return p;
}

async function load() {
  let state: MenuState;
  try {
    state = await send<MenuState>({ cmd: "menu_state" });
  } catch {
    return send({ cmd: "menu_close" });
  }
  if (state.locked) {
    if (state.quiet) return send({ cmd: "menu_close" });
    const methods: { method: "biometric" | "yubikey"; label: string; waiting: string }[] = [];
    if (state.biometric) {
      methods.push({ method: "biometric", label: `Unlock with ${state.biometric}`, waiting: `Unlocking with ${state.biometric}…` });
    }
    if (state.yubikey) methods.push({ method: "yubikey", label: "Unlock with YubiKey", waiting: "Touch your YubiKey…" });
    if (!methods.length) {
      render(note("Riegel is locked — unlock it from the toolbar."));
      setTimeout(() => send({ cmd: "menu_close" }).catch(() => {}), HINT_MS);
      return;
    }
    const options = (): HTMLButtonElement[] =>
      methods.map((m) =>
        item(m.label, "Riegel is locked", async () => {
          render(note(m.waiting));
          try {
            await send({ cmd: "menu_unlock", method: m.method });
            await load();
          } catch {
            render(...options());
          }
        }),
      );
    return render(...options());
  }
  if (otpMode) {
    const withCode = state.matches.filter((m) => m.otp);
    if (!withCode.length) return send({ cmd: "menu_close" });
    return render(
      ...withCode.map((m) =>
        item(m.name, "Fill one-time code", async () => {
          try {
            await send({ cmd: "menu_fill_otp", id: m.id });
          } catch (e) {
            render(note((e as Error).message));
          }
        }),
      ),
    );
  }
  if (!state.matches.length) return send({ cmd: "menu_close" });
  render(
    ...state.matches.map((m) =>
      item(m.name, m.username || "No username", async () => {
        try {
          await send({ cmd: "menu_fill", id: m.id });
        } catch (e) {
          render(note((e as Error).message));
        }
      }),
    ),
  );
}

async function loadPasskey() {
  let state: PasskeyState;
  try {
    state = await send<PasskeyState>({ cmd: "menu_passkey_state" });
  } catch {
    return; // the request is over; the bridge removes this frame
  }
  if ("done" in state) return;
  const ignore = () => {};
  const browser = item("Use the browser instead", "Another passkey or a security key", () =>
    send({ cmd: "menu_passkey_browser" }).catch(ignore),
  );
  const cancel = item("Cancel", "", () => send({ cmd: "menu_passkey_cancel" }).catch(ignore));
  if (state.locked) {
    const methods: { method: "biometric" | "yubikey"; label: string; waiting: string }[] = [];
    if (state.biometric) {
      methods.push({ method: "biometric", label: `Unlock with ${state.biometric}`, waiting: `Unlocking with ${state.biometric}…` });
    }
    if (state.yubikey) methods.push({ method: "yubikey", label: "Unlock with YubiKey", waiting: "Touch your YubiKey…" });
    const options = (): Node[] => [
      ...(methods.length ? [] : [note("Riegel is locked — unlock it from the toolbar.")]),
      ...methods.map((m) =>
        item(m.label, "Riegel is locked", async () => {
          render(note(m.waiting));
          try {
            await send({ cmd: "menu_unlock", method: m.method });
            await loadPasskey();
          } catch {
            render(...options());
          }
        }),
      ),
      browser,
      cancel,
    ];
    return render(...options());
  }
  // Errors the browser can't take over (a cancelled Touch ID, …) stay here.
  const attempt = (waiting: string, req: MenuRequest, retry: () => Node[]) => async () => {
    render(note(waiting));
    try {
      await send(req);
    } catch (e) {
      render(note((e as Error).message), ...retry());
    }
  };
  if (state.kind === "create") {
    const { rpId, userName, vault } = state;
    const where = vault ? `${userName} on ${rpId}, vault ${vault}` : `${userName} on ${rpId}`;
    const options = (): Node[] => [
      note("Save this passkey in Riegel?"),
      item("Save passkey", where, attempt("Saving…", { cmd: "menu_passkey_create" }, options)),
      browser,
      cancel,
    ];
    return render(...options());
  }
  const { rpId, matches } = state;
  const options = (): Node[] => [
    note(`Sign in to ${rpId} with a passkey`),
    ...matches.map((m) =>
      item(m.name, m.user_name, attempt("Signing in…", { cmd: "menu_passkey_get", entry: m.entry }, options)),
    ),
    browser,
    cancel,
  ];
  render(...options());
}

if (mode === "passkey") {
  document.addEventListener("keydown", (e) => e.key === "Escape" && send({ cmd: "menu_passkey_cancel" }).catch(() => {}));
  loadPasskey();
} else {
  load();
}
