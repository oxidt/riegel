// Relays passkey requests between the page script (passkey-page.ts) and the
// background, and shows the extension's passkey frame when the background
// asks for it. Top frame only. A page can forge requests here; that is the
// same as calling navigator.credentials, and the background takes the origin
// from the browser, not from the message.
import { acceptPageMessage, type PasskeyOutcome } from "./passkey";
import type { ToBridge } from "./protocol";

// Closed shadow root so page scripts can't reach the iframe element.
const hostEl = document.createElement("riegel-passkey");
const shadow = hostEl.attachShadow({ mode: "closed" });
shadow.innerHTML = `<style>
  :host { all: initial; position: fixed; z-index: 2147483647; top: 16px; right: 16px; }
  iframe { display: block; border: 0; width: 300px; height: 0; color-scheme: normal;
    border-radius: 10px; box-shadow: 0 8px 28px #0003; }
</style>`;
const frame = document.createElement("iframe");
shadow.append(frame);

function hide() {
  hostEl.remove();
  frame.removeAttribute("src");
  frame.style.height = "0";
}

let current: chrome.runtime.Port | null = null;

window.addEventListener("message", (e) => {
  const accepted = acceptPageMessage(e, window);
  if (!accepted) return;
  const { port: page, request } = accepted;
  let done = false;
  let bg: chrome.runtime.Port | null = null;
  const finish = (outcome: PasskeyOutcome | null) => {
    if (done) return;
    done = true;
    if (outcome) page.postMessage(outcome);
    page.close();
    bg?.disconnect();
    if (current === bg) {
      current = null;
      hide();
    }
  };
  page.onmessage = (m) => m.data?.type === "abort" && finish(null);
  try {
    bg = chrome.runtime.connect({ name: "passkey" });
  } catch {
    return finish({ type: "native" }); // extension reloaded: the browser takes over
  }
  current = bg;
  bg.onMessage.addListener((msg: ToBridge | PasskeyOutcome) => {
    switch (msg.type) {
      case "show":
        frame.src = chrome.runtime.getURL("menu.html?mode=passkey");
        if (!hostEl.isConnected) document.documentElement.append(hostEl);
        break;
      case "resize":
        frame.style.height = `${Math.min(msg.height, 360)}px`;
        break;
      default:
        finish(msg);
    }
  });
  bg.onDisconnect.addListener(() => finish({ type: "native" }));
  bg.postMessage(request);
});
