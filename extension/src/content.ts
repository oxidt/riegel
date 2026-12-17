// Places the extension's menu iframe under focused login fields and fills
// credentials the background sends after the user picked an entry in that
// menu. This script can't request credentials itself.
import { fillForm, fillOtp } from "./fill";
import type { ToContent } from "./protocol";

function isLoginField(el: EventTarget | null): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
  if (el.type === "password") return true;
  if (/username|email/.test(el.autocomplete)) return true;
  if (!["text", "email", "tel"].includes(el.type)) return false;
  return !!(el.form ?? document).querySelector('input[type="password"]');
}

// 2FA code fields: marked as such, or named like one and short enough.
const OTP_HINT = /(^|[^a-z])(otp|totp|2fa|mfa|one.?time|verification.?code|auth(entication)?.?code|security.?code)([^a-z]|$)/i;
function isOtpField(el: EventTarget | null): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement) || el.disabled || el.readOnly) return false;
  if (el.autocomplete === "one-time-code") return true;
  if (!["text", "tel", "number"].includes(el.type)) return false;
  const label = [el.name, el.id, el.placeholder, el.getAttribute("aria-label") ?? ""].join(" ");
  const short = el.maxLength >= 1 && el.maxLength <= 8;
  return OTP_HINT.test(label) || (el.inputMode === "numeric" && short);
}

// Closed shadow root so page scripts can't reach the iframe element.
const hostEl = document.createElement("riegel-menu");
const shadow = hostEl.attachShadow({ mode: "closed" });
shadow.innerHTML = `<style>
  :host { all: initial; position: fixed; z-index: 2147483647; }
  iframe { display: block; border: 0; width: 280px; height: 0; color-scheme: normal;
    border-radius: 10px; box-shadow: 0 8px 28px #0003; }
</style>`;
const frame = document.createElement("iframe");
shadow.append(frame);

let anchor: HTMLInputElement | null = null;

function hide() {
  hostEl.remove();
  frame.removeAttribute("src");
  frame.style.height = "0";
  anchor = null;
}

function place() {
  if (!anchor) return;
  const r = anchor.getBoundingClientRect();
  hostEl.style.top = `${r.bottom + 4}px`;
  hostEl.style.left = `${r.left}px`;
}

function open(field: HTMLInputElement, mode: "login" | "otp") {
  anchor = field;
  frame.src = chrome.runtime.getURL(`menu.html?mode=${mode}`);
  if (!hostEl.isConnected) document.documentElement.append(hostEl);
  place();
}

chrome.runtime.onMessage.addListener((msg: ToContent, sender) => {
  if (sender.id !== chrome.runtime.id || sender.tab) return; // background only
  switch (msg.type) {
    case "resize":
      frame.style.height = `${Math.min(msg.height, 320)}px`;
      break;
    case "close":
      hide();
      break;
    case "fill":
      // The background checked this origin; make sure we're still on it.
      if (location.origin === msg.origin) fillForm(msg.username, msg.password, anchor);
      hide();
      break;
    case "fill_otp":
      if (location.origin === msg.origin) fillOtp(msg.code, anchor);
      hide();
      break;
  }
});

document.addEventListener(
  "focusin",
  (e) => {
    if (e.target === anchor) return;
    if (isOtpField(e.target)) open(e.target, "otp");
    else if (isLoginField(e.target)) open(e.target, "login");
  },
  true,
);
document.addEventListener(
  "focusout",
  (e) => {
    // Focus moving into our iframe makes the (closed) host the active element.
    if (e.target === anchor) setTimeout(() => document.activeElement !== hostEl && hide());
  },
  true,
);
document.addEventListener("keydown", (e) => e.key === "Escape" && hide(), true);
window.addEventListener("scroll", place, true);
window.addEventListener("resize", place);
