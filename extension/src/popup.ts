import type { Match, PopupRequest, Reply, Status } from "./protocol";

const app = document.getElementById("app")!;

async function send<T>(req: PopupRequest): Promise<T> {
  const reply: Reply<T> = await chrome.runtime.sendMessage(req);
  if (!reply.ok) throw new Error(reply.error);
  return reply.result;
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {},...children: (Node | string)[]) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

function showError(e: unknown) {
  app.querySelector(".error")?.remove();
  app.append(el("p", { className: "error", textContent: e instanceof Error ? e.message : String(e) }));
}

chrome.runtime.onMessage.addListener((message, sender) => {
  if (sender.id === chrome.runtime.id && message?.event === "locked") {
    app.replaceChildren();
    window.close();
  }
});

async function render() {
  let status: Status;
  try {
    status = await send<Status>({ cmd: "status" });
  } catch (e) {
    app.replaceChildren(el("p", { className: "error", textContent: `Cannot reach riegel host: ${(e as Error).message}` }),
      el("p", { className: "hint", textContent: "Run `riegel install-host` from the signed Riegel.app." }));
    return;
  }
  if (!status.vault_exists) {
    app.replaceChildren(el("p", { className: "hint", textContent: "No vault yet. Run `riegel init`." }));
  } else if (!status.unlocked) {
    renderLocked(status);
  } else {
    await renderUnlocked(status);
  }
}

function renderLocked(status: Status) {
  const input = el("input", { type: "password", placeholder: "Master password", autofocus: true });
  const form = el("form", {}, input, el("button", { type: "submit", textContent: "Unlock" }));
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await send({ cmd: "unlock", password: input.value });
      await render();
    } catch (e) {
      showError(e);
    }
  };
  const children: Node[] = [];
  if (status.biometric) {
    const unlock = async (auto: boolean) => {
      try {
        await send({ cmd: "unlock_biometric", auto });
        await render();
      } catch (e) {
        if (!auto) showError(e);
      }
    };
    const touch = el("button", { className: "primary", textContent: `Unlock with ${status.biometric}` });
    touch.onclick = () => unlock(false);
    children.push(touch, el("p", { className: "or", textContent: "or" }));
    unlock(true);
  }
  if (status.yubikey) {
    // No auto-prompt: it would block on a touch the user didn't ask for.
    const key = el("button", { className: status.biometric ? "" : "primary", textContent: "Unlock with YubiKey" });
    key.onclick = async () => {
      key.textContent = "Touch your YubiKey…";
      try {
        await send({ cmd: "unlock_yubikey" });
        await render();
      } catch (e) {
        key.textContent = "Unlock with YubiKey";
        showError(e);
      }
    };
    if (status.biometric) children.splice(1, 0, key); // after Touch ID, before "or"
    else children.push(key, el("p", { className: "or", textContent: "or" }));
  }
  const title = el("p", { className: "hint", textContent: `${status.vault || "Vault"} is locked` });
  app.replaceChildren(title, ...children, form, lockButton());
}

function lockButton() {
  const lock = el("button", { className: "link", textContent: "Lock Riegel" });
  lock.onclick = async () => {
    app.replaceChildren();
    try {
      await send({ cmd: "lock" });
      window.close();
    } catch (e) {
      showError(e);
    }
  };
  return lock;
}

async function renderUnlocked(status: Status) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const lock = lockButton();
  const header = el("header", {}, el("span", {}, "Riegel", el("small", { textContent: ` · ${status.vault}` })), lock);

  let matches: Match[], revision: string, origin: string;
  const tabId = tab?.id;
  if (!tabId || !tab.url || !/^https?:/.test(tab.url)) {
    app.replaceChildren(header, el("p", { className: "hint" }, "Open a website to see its logins."));
    return;
  }
  try {
    origin = new URL(tab.url).origin;
    const result = await send<{ matches: Match[]; revision: string } | undefined>({ cmd: "login_list", tabId, origin });
    // An unpacked rebuild can leave the old worker answering unknown commands with { ok: true }.
    if (!result) {
      const reload = el("button", { className: "primary" }, "Reload extension");
      reload.onclick = () => chrome.runtime.reload();
      app.replaceChildren(header, el("p", { className: "hint" }, "Reload the extension, then reopen Riegel to see your logins."), reload);
      return;
    }
    ({ matches, revision } = result);
  } catch (e) {
    app.replaceChildren(header);
    showError(e);
    return;
  }
  const site = el("p", { className: "site" }, origin);
  const edit = (match?: Match) => {
    const user = el("input", { value: match?.username ?? "", readOnly: !!match, autocomplete: "off" });
    const password = el("input", { type: "password", required: true, autocomplete: "new-password" });
    const generate = el("button", { type: "button" }, "Generate");
    const reveal = el("button", { type: "button" }, "Show");
    const save = el("button", { type: "submit", className: "primary" }, match ? "Update password" : "Save login");
    const cancel = el("button", { type: "button" }, "Cancel");
    cancel.onclick = () => render();
    generate.onclick = async () => {
      generate.disabled = true;
      try {
        password.value = (await send<{ password: string }>({ cmd: "generate" })).password;
        password.focus();
      } catch (e) { showError(e); }
      finally { generate.disabled = false; }
    };
    reveal.onclick = () => {
      password.type = password.type === "password" ? "text" : "password";
      reveal.textContent = password.type === "password" ? "Show" : "Hide";
    };
    const form = el("form", {}, el("label", {}, "Username", user), el("label", {}, "New password", password),
      el("div", { className: "actions" }, generate, reveal),
      el("p", { className: "hint" }, "Saves in Riegel only. Select the login afterward to fill the page."),
      el("div", { className: "actions" }, cancel, save));
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      if (save.disabled || generate.disabled) return;
      save.disabled = true;
      try {
        await send({ cmd: "save_login", tabId, origin, revision, entry: match?.id, username: user.value, password: password.value });
        password.value = "";
        await render();
      } catch (e) { showError(e); save.disabled = false; }
    };
    app.replaceChildren(header, site, el("strong", {}, match?.name ?? "New login"), form);
    (match ? password : user).focus();
  };
  const list = el("ul");
  for (const m of matches) {
    const initial = [...m.name].find((c) => /[\p{L}\p{N}]/u.test(c))?.toUpperCase() ?? "?";
    const item = el("button", {},
      el("i", { className: "av", textContent: initial }),
      el("div", {}, el("strong", { textContent: m.name }), el("span", { textContent: m.username || "No username" })));
    item.onclick = async () => {
      try {
        await send({ cmd: "fill", tabId: tab!.id!, id: m.id });
        window.close();
      } catch (e) {
        showError(e);
      }
    };
    const row = el("li", {}, item);
    if (m.otp) {
      const code = el("button", { className: "otp", textContent: "2FA", title: "Fill the one-time code" });
      code.onclick = async () => {
        try {
          await send({ cmd: "fill_otp", tabId: tab!.id!, id: m.id });
          window.close();
        } catch (e) {
          showError(e);
        }
      };
      row.append(code);
    }
    if (origin.startsWith("https:")) {
      const update = el("button", { className: "otp", title: `Update password for ${m.name}` }, "Update");
      update.onclick = () => edit(m);
      row.append(update);
    }
    list.append(row);
  }
  app.replaceChildren(header, site, matches.length ? list : el("p", { className: "hint", textContent: "No logins for this site." }));
  if (origin.startsWith("https:")) {
    const add = el("button", { className: "primary" }, "New login");
    add.onclick = () => edit();
    app.append(add);
  }
}

render();
