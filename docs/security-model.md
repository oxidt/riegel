# Security model

- Local key (random, per device) encrypts the vault file; master password (Argon2id, 64 MiB) wraps it.
  Sync uses separate shared sync keys wrapped per device (see [docs/sync-protocol.md](sync-protocol.md)).
- Touch ID: local key in the data-protection Keychain with `biometryCurrentSet` (with
  `--allow-password`: `biometryCurrentSet` or the device password),
  `WhenPasscodeSetThisDeviceOnly`. Needs the signed bundle — unsigned builds can't access it.
- Windows Hello: a Hello key credential signs a fixed challenge; SHA-256 of the
  (deterministic RSA) signature seals the local key in `%LOCALAPPDATA%\riegel\hello.key`.
- Host keeps only the local key in memory; locks 5 min after the last unlock/fill or when the browser closes.
- macOS: the host only serves a parent process that is a browser signed by a known team
  (`crates/riegel/src/caller.rs`: Chrome, Brave, Edge — add yours via `codesign -dv <app>`).
- Credentials match on scheme + host + port; https logins are never offered on http.
- The in-page menu is an extension-owned iframe that only accepts clicks while actually visible;
  content scripts can't request credentials. The host re-checks entry vs. page URL on every release.
- `riegel rotate-key` replaces the local key (re-enable biometrics afterwards). It protects only what is
  written from now on: a leaked old copy still opens with the old password, and for a synced vault it
  also holds that device's sync key and the bucket credentials. After such a leak remove the device
  from a trusted one (`riegel sync remove-device`), pair it again and replace the bucket's access key.
  `riegel sync rotate` replaces the sync key.
- Biometric records are per vault path. Windows Hello refuses keys that aren't hardware-backed.
- The unpacked extension uses the development ID from its manifest. Distribution builds
  register the Chrome Web Store ID instead. Keep the extension signing key private.

## Passkeys

- One passkey per entry, in its `passkey` field: synced, merged and kept in the history like any
  field. `riegel-core` (`passkey.rs`) owns the format, described in
  [docs/sync-protocol.md](sync-protocol.md) ("Ops").
- ES256 or ML-DSA-44/65/87 (post-quantum, RFC 9964): a new passkey gets the first of the site's
  algorithms Riegel supports (ES256 when the site names none), so a site that offers ML-DSA first
  gets an ML-DSA passkey. Attestation "none". The signature counter is always 0 and the credential
  says it is backed up: every device of the vault holds the key. Riegel builds from before ML-DSA
  show an ML-DSA passkey as one from a newer version and don't use it.
- The browser host is the only place that checks the page's origin (which the extension takes from
  the browser, never from the page) against the site's rp id: the rp id must be the page's host or
  a parent domain that is not a public suffix, over https (http only for `localhost`). The host
  builds clientDataJSON from that origin and uses a passkey only for its own rp id.
- User verification: every sign-in and every new passkey through the browser asks for Touch ID /
  Windows Hello for that request, even during the browser's five-minute idle window. Only then does the site see
  the user as verified. Without biometric unlock for the vault the user is not verified, and sites
  that require it are refused (use the browser's own passkeys there).
- iPhone AutoFill: the system checks the site against the rp id and builds clientDataJSON; Riegel
  signs only for the passkey's own rp id, and marks the user verified because the extension reads the
  vault key behind Face ID for that very request. The vault files and Face ID keys sit in the App Group
  (`group.com.oxidt.riegel`, complete file protection; Keychain items in the group's access group,
  same access control as before). The suggestions the system shows (sites, usernames, passkey ids,
  no secrets) are also kept in `autofill.identities` next to the vaults, so one vault's update keeps
  the others'.
- Mac AutoFill: the same, with Touch ID: user verified because Rust read the vault key behind Touch
  ID for that very request (no master password, no key derivation in the extension). The extension
  is sandboxed; it reaches the vault files where they are through the temporary exception
  `com.apple.security.temporary-exception.files.home-relative-path.read-write` for
  `~/Library/Application Support/riegel/` (allowed outside the Mac App Store), and reads the Touch ID
  keys the app saved through the shared Keychain access group `BGST57SQUV.com.oxidt.riegel`. Its only
  network use is the sync after saving a passkey. `autofill.identities` sits next to the vaults.
- The private key is never shown: histories, `--reveal` and copy show only site, user name and
  date. Riegel builds from before passkeys keep the field, but would show it like any unknown
  field when its history version is revealed.
- In the browser, a page script in the page's own world takes over `navigator.credentials.get`
  and `create`. It holds nothing and decides nothing: it passes a copy of the site's options to
  an isolated content script (the bridge), which accepts only trusted messages from its own
  window and origin, and gets back either "ask the browser" (it then calls the browser's own
  function with the original options) or the finished credential. A page forging these
  messages gets what it would get by calling `navigator.credentials` itself.
- Only the background talks to the host. It takes the page's origin from the browser's sender
  info of the bridge (top frame only), never from the message; the host checks it against the
  rp id on every request. The host signs or creates a passkey only after a click in the
  extension-owned frame (the in-page menu's frame, which only accepts clicks while actually
  visible): pick a passkey to sign in, or **Save passkey** to create one. **Use the browser
  instead** hands the request to the browser's own dialog; **Cancel** (or Escape) rejects it.
- The browser handles, without Riegel asking: sign-ins when Riegel has no passkey for the site
  (or the vault isn't set up, or the host doesn't answer), registrations with none of Riegel's
  algorithms or for a security key (`cross-platform`), and sites that require user verification when Touch ID /
  Windows Hello isn't set up for the vault. A credential Riegel already holds (`excludeCredentials`)
  gets the site an `InvalidStateError`.
- Limits: top frame only (passkeys inside iframes stay with the browser), conditional mediation
  (passkeys offered in the username field's autofill) goes to the browser, no
  extensions (`prf`, `largeBlob`, …; `credProps` reports a discoverable credential), and the
  site's `timeout` is not enforced. A page can tell whether Riegel has a passkey for it: the
  frame appears only then (or while the vault is locked).

### Manual browser check

1. `scripts/check.sh`, then load `extension/dist` unpacked and `riegel install-host`
   (or the dev host); unlock Riegel.
2. On https://webauthn.io: register (user verification "preferred"): Riegel's frame asks
   "Save this passkey in Riegel?" with webauthn.io, the user name and the vault; **Save
   passkey**, then Touch ID. The site reports success; the entry shows a passkey in the app.
3. Authenticate: the frame lists the passkey; pick it, Touch ID; the site signs you in.
4. Register again with the same user name: the site reports the credential already exists.
5. Register with **Use the browser instead**: Chrome's own passkey dialog appears.
6. Lock Riegel, authenticate: the frame offers to unlock; after unlocking it lists the passkey.
7. In a profile whose vault has no passkey for the site, authenticate: Chrome's own dialog
   appears directly, with no Riegel frame.
8. Start a sign-in and press Escape in the frame: the site reports the request was cancelled.
