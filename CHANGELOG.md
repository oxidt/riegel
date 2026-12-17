# Changelog

Notable changes to Riegel. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
No version has been released yet; everything is at 0.1.0.

## Unreleased

### All Vaults

#### Added

- Desktop app: an icon per vault in the switcher, the All Vaults list (in place of the vault name),
  the unlock screen and the dialogs that add a vault: the name's first letter on one of 8 colours
  picked from the name, or a symbol and colour chosen in the vault menu → **Vault details…**,
  which also shows the vault's file with **Copy path** and **Show in Finder**. Stored per device
  next to the name in `vaults.json` (`icon`, `color`); builds before this one drop them when they
  rewrite the file. The switcher no longer shows the file path on hover.

- Desktop app: **Link another vault…** in the vault menu keeps another vault's local key in the
  open vault (field `local_links`, never uploaded; older builds keep it when they rewrite the
  vault). Unlocking that vault opens the linked ones too, without their password hashing. The
  switcher offers **All Vaults** with one list and search over every open vault; each entry opens
  and changes in its own vault, and each open vault syncs on its own. Picking a linked vault
  doesn't lock the others; Lock and auto-lock close them all. A link that no longer opens its
  vault (`riegel rotate-key`, file gone) leaves that vault closed with a notice and **Link
  again**. Only the app follows links, one level deep (README "All Vaults").

- All Vaults is in the switcher as soon as there are two vaults. Picking it asks for each vault
  not open yet with its own unlock and links it silently; **Skip** keeps it apart (field
  `local_kept_apart`, local only, kept by older builds) and it isn't asked again. Picking a single
  vault that isn't open opens it in addition and links it, with a notice and **Undo**; a new vault
  created while one is open is linked too. Unlinking keeps a vault apart.
- `vaults.json` remembers the vault the app unlocked directly last (`opener`); the app's unlock
  screen shows it after Lock, auto-lock and relaunch. Only a hint: the CLI and the browser ignore
  it, and builds before this one drop it when they rewrite the file. Every change to
  `vaults.json` now holds `vaults.json.lock`, so concurrent changes (app and CLI) are never lost.

#### Changed

- Desktop Touch ID prompt: `unlock the vault "<name>" and the vaults linked to it`.
- Desktop app: picking a single vault in the switcher while unlocked no longer locks anything; it
  makes that vault active for the CLI and the browser, as before All Vaults.

### Secrets for agents

#### Added

- `riegel capabilities --json` lists configured proxy commands after approval and hides
  private targets. `riegel session --for 15m` or `--for 1h` lets one connection repeat
  one approved read. Ordinary `riegel request` calls still prompt every time.
- **Proxy only** now offers Cloudflare and GitHub presets. Allow several actions on one host
  per token, test each through the signed Mac broker, and revoke them individually.
- `riegel request HOST GET /exact/path` uses the signed Mac broker to read a configured HTTPS
  endpoint. Choose the hostname, exact path and allowed JSON fields under **Proxy only → Custom GET**.
  Each call requires approval. Replacing the bearer token clears the endpoint binding.
- **Agent access on this device** now offers Off (default), Proxy only and Environment.
  Bind a Proxy only entry to one repository and approve `riegel request github issue get OWNER/REPO NUMBER`
  to return just the title. The signed Mac app's sandboxed XPC service handles approval and the
  GitHub request. The CLI receives no token and refuses to proceed without a verified service.
- In Environment mode, each `riegel run` requires approval, clears the inherited environment
  and masks literal copies of approved fields in stdout and stderr.
- `riegel run --env NAME=ENTRY[:FIELD] [--for 10m] -- COMMAND`: runs a command with entries in its
  environment after an approval that names each entry, field and variable, the vault,
  the program's full path with its arguments, the working directory and the time limit. Never
  the master password; entry names exactly as stored; anything the approval can't show exactly is refused (commands
  and folders: plain ASCII; names: letters, digits and ASCII punctuation; nothing too long). Stops the command's process group when the time is
  up or the command exits. Exit codes 122–127 for its own outcomes (README "Secrets for agents").
- `riegel run` without Touch ID (lid closed, or not turned on for the vault) asks a registered,
  plugged-in YubiKey instead; when neither can ask it refuses (125) naming what is missing and how
  to fix it. Cancel never goes on to the next way (126).
- `riegel biometric enable --allow-password` (macOS): the Keychain item also opens with the Mac
  login password, which the system asks for when no sensor is usable. Prints a warning: anyone who
  knows that password can then open the vault on this Mac.
- A YubiKey unlock from the CLI (every command, and `riegel yubikey test`) shows a window, frontmost
  and above other windows, with the same sentence the Touch ID sheet would show and `Touch your
  YubiKey to approve.`, with Cancel (or Escape). A touch after Cancel releases nothing; the key is
  told to stop waiting.
- Desktop app (macOS): "Approvals…" in the vault menu turns Touch ID unlock on or off, and the Mac
  login password with it (with the same warning), and lists the registered YubiKeys (adding and
  removing stays in the CLI).

#### Changed

- The CLI reads a vault's Keychain item whenever it has one, also with no usable sensor: an item
  that allows the Mac password asks for it then; one that doesn't is reported unavailable after
  the read, no longer before it.

- Touch ID with the lid closed (or no fingerprint set up) reports that it is unavailable, not that it is off: Mac AutoFill no
  longer asks to turn Touch ID on again then, and passkey sign-in says why it can't verify.
- Every Touch ID sheet now says what it releases: `read the password of the entry matching
  "stripe"` for `get`, `show the password of the entry matching …` for `show --reveal`,
  `show the past values of the entry matching …` for `history --reveal` (`… of an entry` when the
  query has characters other than letters, digits and ASCII punctuation),
  `pair a new device with the vault …` for `sync pair`, `sign in to … with a passkey` and
  `create a passkey for …` in the browser, `unlock the vault "…"` (with "for the browser" or
  "for AutoFill" where it applies; without the name if it has other characters) everywhere else.
- One-time code settings with a period of 0 or a digit count outside 1–9 are refused when parsed,
  instead of crashing when a code is made.

### Mac AutoFill

#### Added

- AutoFill extension for Safari and Mac apps (passwords and passkeys), embedded in Riegel.app by
  `macos/bundle.sh`: same behaviour as the iPhone's, for vaults with Touch ID (unlocks with Touch ID
  only, one prompt per vault). Sandboxed; reaches the vault files where they are. Suggestions appear
  after the first use of Riegel's list (the extension keeps them, not the app) and can be out of date.
- `bundle.sh`: `APP=…` sets where the bundle goes. With the extension, Riegel.app is signed with the
  explicit `com.oxidt.riegel` profile Xcode keeps (it carries the AutoFill entitlement).

### Mac menu bar

#### Added

- Riegel icon in the menu bar while the Mac app runs: Open Riegel, Lock, Quit Riegel. Closing the
  window keeps the app running there; ⌘Q quits.

### iPhone AutoFill

#### Added

- AutoFill extension for passwords and passkeys, for vaults with Face ID (unlocks with Face ID only).
  Suggestions per site, a searchable list, passkey sign-in and saving new passkeys (one sync of at most
  about 5 seconds afterwards). Vault menu → AutoFill… shows whether it is on and for which vaults.
- Entry: a Passkey row, ⋯ → Remove Passkey….
- Setup after connecting a vault: Face ID, then AutoFill (system prompt on iOS 18, Settings on iOS 17),
  each with Not Now; replaces the Face ID alert. Shown once after an unlock while AutoFill is off.
  AutoFill… turns it on the same way and offers Face ID for the open vault.

#### Changed

- Vault files move to the App Group container on first launch, Face ID keys to the group's Keychain
  access group at the next Face ID unlock (AutoFill can't use a vault until then).
- Passkey lists and summaries no longer decode private keys (4 000 passkeys: about 800 ms → 2 ms); a
  damaged key fails when it is used, with its own message. Unlock frees the decrypted text earlier
  (worst-case vault: peak 53.8 → 46.9 MiB).

### Passkeys (browser extension)

#### Added

- Chromium extension: sign in with a passkey stored in Riegel, and save new passkeys to Riegel,
  confirmed in Riegel's in-page frame. **Use the browser instead** hands any request to the
  browser's own dialog, which also takes every request Riegel can't serve. Top frame only;
  passkey autofill (conditional mediation) stays with the browser.
- Passkeys checked end to end through the native host with an independent verifier
  (@simplewebauthn/server), and against oxidt-auth's relying party (`crates/riegel-rp-test`).

#### Fixed

- Entries holding only a passkey are no longer offered for filling passwords.

### Passkeys (core)

#### Added

- An entry can hold one passkey (ES256), in a new field `passkey` that syncs, merges and keeps its
  history like any other field. No new sync format: older format 4 builds keep the field unchanged.
- Native host: `passkey_match`, `passkey_get` and `passkey_create` for the browser extension (the
  extension's part comes later). The host checks the page's origin against the site's rp id and asks
  for Touch ID / Windows Hello for every sign-in and creation.
- iPhone bridge: AutoFill identities, passwords and passkeys for the AutoFill extension (see
  "iPhone AutoFill" above).
- `riegel list` and `riegel show` mark entries with a passkey; `riegel passkey rm <entry>` removes
  one after a confirmation. Mac: a Passkey row in the entry, **⋯ → Remove passkey…**.
- History shows a passkey's site, user name and creation date, never its key.

### Change log / history (format 4)

Protocol: "Change log" in [docs/sync-protocol.md](docs/sync-protocol.md).

#### Added

- Every change is kept as a field-level record: `riegel history <entry>` (values with `--reveal`),
  `riegel restore <entry> --to <n>`, `riegel deleted`, `riegel undelete <entry>`.
- Edits of different fields on two devices both survive; of the same field, the losing edit stays
  in the history, flagged.
- A synced copy that lost changes at the same epoch is repaired by the next sync of a device that
  had them, and reported.
- Changes a sync removes from the local vault are set aside, not deleted: shown in the history,
  restorable, discarded after 90 days. `riegel sync` prints such notices once.
- Mac and iPhone: entry ⋯ → History… (versions newest first, concurrent edits flagged; only name,
  website, username and matching shown plainly, everything else, notes included, hidden until
  revealed; restore with a confirmation, offered only when it can succeed), Recently deleted with
  the days left, Set aside (only when non-empty), and sync notices as one line in the sync status
  area, kept until each one is dismissed.

#### Changed

- Mac and iPhone keep only daily things on screen: entry list, search, entry detail, add/edit,
  lock and one sync status indicator. Connect a device, sync settings and devices, set up sync,
  recently deleted and set aside moved into the sidebar's ⋯ menu on the Mac (the vault menu on the
  iPhone); History is in each entry's ⋯ menu. On the Mac "Sync now" is a click on the status line.

- The vault file and the synced copy use format 4. Vaults convert on first load; a synced vault is
  upgraded in place by the first device that syncs with this build, the others follow on their
  next sync. Nobody pairs again. Older builds refuse format 4 ("update Riegel").
- When a device accepts a new sync key generation, it keeps only what the synced copy holds plus
  its own changes: values a removed device forged for a device that had not seen the removal no
  longer travel on. A repair of the generation a device held merges instead.
- History is bounded: the 10 newest versions of each field are kept; a deleted entry is purged 90
  days after its deletion and leaves a small tombstone.
- The synced copy is padded to a multiple of 4 KiB.

### Per-device keys and pairing

Protocol and threat model: [docs/sync-protocol.md](docs/sync-protocol.md).

#### Added

- Every device has its own key pair. The shared sync key has generations; a new one is made on
  every removal and with `riegel sync rotate`.
- Pairing: `riegel sync pair` shows a QR code that holds no vault key and no bucket secret and
  expires after 10 minutes. The new device shows six digits, which you type on the approving
  device.
- `riegel sync devices` and `riegel sync remove-device`: a removed device can't read anything
  written afterwards. Devices and recovery kits it added are listed and can be removed with it.
- Recovery kit: `riegel sync recovery-kit` and `riegel sync recover`.
- `riegel sync repair` for a missing, damaged, rolled-back or oversized synced copy. It names
  every device that gets the new key.
- Mac app: "Connect a device" with QR code and code entry, device list with removal, recovery
  kit, repair, rotate sync key.
- iPhone app: pair by scanning the QR code, read-only device list, and a "this iPhone was
  removed" state that keeps the entries.

#### Changed

- **Breaking:** sync format 3. The first device that syncs upgrades the vault; every other
  device must be paired again.
- **Breaking:** `riegel sync export` and join strings (`riegel-sync-1.`) are gone. Use
  `riegel sync pair` and `riegel sync join`.
- `riegel rotate-key` only replaces the local vault key. For a leaked file of a synced vault,
  remove that device instead.
- A synced copy that is missing is never re-created silently; that needs `riegel sync repair`.
- A device's name in the list defaults to the Mac's Computer Name (Sharing settings), not its
  host name.
- When the bucket can't say whether a new device took the answer (403), pairing reports
  "approved, not confirmed" instead of "connected". Its answer stays in the bucket until the
  code expires and is deleted then, by the Mac or CLI that approved it or by its next sync.

#### Security

- A copy with a new key generation is accepted only with a proof made with the previous key, so
  a removed device can't introduce a key or re-add itself.
- A device entry can't change once known, and a new key generation replaces the device list
  instead of merging it.
- A new device checks the vault against the pairing code, not against the answer it receives,
  and only syncs to the bucket named in the code.
- Known limit: a removed device that keeps the bucket access key can still disrupt sync and can
  push forged entries through a device that was offline during the removal. Replace the bucket
  key at the provider after removing a device you don't trust.

### On `main`

#### Added

- 2026-11-20: Mac app: set up, watch and turn off sync without the terminal; QR code to connect
  the iPhone.
- 2026-11-20: `scripts/check.sh`, a development sandbox (`scripts/dev-env.*`) and scripted Mac
  app screenshots (`scripts/desktop-shots.sh`); `ios/scripts/run.sh` for simulator and iPhone.
- 2026-11-19: iPhone app (SwiftUI) that joins a synced vault, with Face ID unlock.
- 2026-11-19: End-to-end encrypted sync through any S3-compatible bucket. Works offline;
  concurrent edits merge per entry.
- 2026-11-19: Multiple vaults with a switcher (`riegel vault`).
- 2026-11-19: One-time codes (TOTP) in the CLI, the Mac app and browser autofill.
- 2026-11-19: Unlock with a YubiKey touch; Touch ID in the CLI; `get --copy`, `add --generate`.
- 2026-10-28: Vault core, CLI, Chromium extension with inline autofill, Touch ID and Windows
  Hello unlock, Mac app, `riegel rotate-key`.

#### Fixed

- 2026-11-20: Sync errors are classified (offline, access denied, damaged copy, changed
  elsewhere) instead of one generic failure.
- 2026-11-19 to 20: Findings from five review rounds on sync, the iPhone bridge and the app:
  lock-file names, damaged remote copies, safe removal of a vault, stale edits and stale Face ID
  keys.
- 2026-11-19: Copy and paste shortcuts in the Mac app; Touch ID offered only when the sensor is
  usable; empty usernames, passwords and searches.
- 2026-10-28: Hardened URL matching, unlock and vault writes after a security review.
