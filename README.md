# Riegel

Riegel is a local password manager for logins, passkeys, and one-time codes. Keep your vault on one device or sync it through your own S3 bucket. This is a source preview.

![Riegel desktop showing the logins in a vault](docs/screenshots/desktop/02-list.png)

## Mac downloads

The public release channel is [oxidt/riegel on GitHub](https://github.com/oxidt/riegel/releases).
Until the first release, you can build a local preview with `macos/release.sh preview`.
See [Mac and browser distribution](docs/distribution.md) for signing requirements, extension packaging and updates.

## Try it on a Mac

From a clone of this repo, use Bash or Zsh with Rust stable and the Xcode command line tools installed. The first run compiles Riegel. The demo creates a temporary vault and works without an Apple developer account.

```sh
source scripts/dev-env.sh
riegel-dev init
riegel-dev add Example --url https://example.com -u demo --generate
riegel-dev list
```

Choose a throwaway master password at the first prompt. Use it again for `add` and `list`. The list should show `Example  demo  https://example.com`. Run `riegel-dev-off` when finished to delete the demo vault and restore your shell settings.

| Platform | What you can try |
| --- | --- |
| macOS | Password-based CLI and desktop demo. The [signed setup](#signed-setup-on-macos) adds Touch ID, native AutoFill, and browser integration for Chrome, Brave, and Edge. |
| iPhone | SwiftUI app, Face ID, and system AutoFill. See the [iPhone build guide](ios/README.md). |
| Windows | CLI build instructions below. Windows Hello is untested on hardware. The browser extension cannot connect on Windows yet. |

[Security and private reporting](SECURITY.md) · [Sync protocol](docs/sync-protocol.md) · [MIT license](LICENSE)

## Signed setup on macOS

```sh
cp <Mac Team Provisioning Profile> macos/embedded.provisionprofile   # gitignored
macos/bundle.sh                              # builds + signs dist/Riegel.app
alias riegel="$PWD/dist/Riegel.app/Contents/MacOS/riegel"   # run from the repo root

riegel init
riegel add GitHub --url https://github.com -u me      # --exact: no subdomains
riegel match-mode <id> exact                     # change later
riegel biometric enable
riegel yubikey add blue                          # optional: unlock with a touch on a YubiKey (macOS)
riegel vault add Work                            # more vaults; switch in the app or with `riegel vault use Work`
open dist/Riegel.app                             # desktop vault manager
riegel install-host                              # registers host for installed browsers
(cd extension && bun install && bun run build)
```

For `riegel request`, Xcode must also sign `com.oxidt.riegel.broker` with the shared Riegel
Keychain group. Keep `RiegelBroker.xpc` inside the app. A standalone Cargo build cannot make requests.

While the app runs, Riegel sits in the menu bar: Open Riegel, Lock, Quit Riegel. Closing the window
keeps it running there (Open Riegel or the Dock icon brings the window back); ⌘Q quits. Auto-lock
after 5 idle minutes works the same with the window closed.

**Lock Riegel** in the Mac menu bar, desktop vault or extension popup locks the desktop
and every browser connected to the same Riegel profile. Mac sleep, screen lock and user
switching also end these sessions. The desktop clears a copied secret if it is still on
the clipboard. Each session has its own five-minute idle timer. Unlocking one leaves the
others locked. Lock notifications carry no passwords or vault keys.

### Quick access and first login

With Riegel running on the Mac, press **⌘⌥R** to bring it forward. Unlock if needed,
type in Search and press Return to open the first result. Use ↓ and ↑ to choose another.
The menu bar shows the shortcut when available.

An empty vault offers **Add a login**, **Import logins…**, Touch ID setup and optional sync.
For Mac AutoFill, enable Touch ID for this vault and follow the [AutoFill steps](#autofill-on-the-mac-safari-and-mac-apps).

On an HTTPS site, open the Chromium extension popup and choose **New login** or
**Update** next to an account. Enter a password or click **Generate**, then save.
Select the login to fill it. Saving changes the vault only. You still need to submit
the form on the website. Riegel does not capture form submissions. New entries use
exact host matching. If the site or vault changed, reopen the popup before saving.

### Import, backup and export

Select a single vault on the desktop, then **⋯ → Import, backup and export…**.

- **Import** accepts Enpass JSON and UTF-8 login CSV files from 1Password 8, Bitwarden and Apple Passwords.
  In [Enpass desktop](https://help.enpass.io/personal/latest/all/importing-from-enpass), use
  **File → Export**, select a vault and choose **.json**. In Riegel choose **Choose CSV or JSON…**.
  Enpass logins and passwords use the first active website, username (email if absent),
  password and one-time code, plus the item title and note. Trashed and archived items,
  deleted fields, additional fields, attachments and password history are omitted.
  Keep each export under 16 MiB and delete the plaintext file after verifying the import.
  Check the counts before confirming. The first username and URL pair wins (name instead
  of URL when absent). Existing entries stay unchanged. Imported logins use exact host matching.
  Riegel skips archived items, non-login Bitwarden rows, multiple Bitwarden URLs, invalid
  one-time codes, rows without a title or URL, and rows without a password or one-time code.
  Folders, tags, custom fields and passkeys are outside this format.
- **Back up** saves an encrypted `.riegel` file with the current master password.
  It includes passkeys, history, recently deleted entries and set-aside changes. It excludes
  sync credentials, device membership and links to other vaults. Back up each vault separately.
- **Restore from backup…** is on the vault creation screen. If you have an existing vault,
  lock it and choose **New vault…** in the switcher first. Choose the backup and enter the
  master password from when you made it. The restored vault uses that password, a fresh key
  and a new vault ID. Sync is off. The backup and existing vaults stay unchanged.
- **Export CSV** writes current logins with a password or one-time code. Columns are
  `Title,URL,Username,Password,Notes,OTPAuth`. Matching rules, history and passkeys are omitted.
  **CSV is plaintext**, including notes and one-time code secrets. Avoid spreadsheets and
  delete the CSV after verifying the migration. Both export and backup require the master
  password and a new destination file.

### All Vaults

With two or more vaults, the app's switcher offers **All Vaults**: one list and one search over
every open vault, each row with its vault's name. Picking it asks for each vault that isn't open
yet with that vault's own unlock (password, Touch ID or YubiKey), one after the other, and links
it: its local key is kept in the vault you unlocked directly (local only, never synced), so from
then on one unlock opens them all. **Skip** keeps a vault apart; it isn't asked again (vault menu
**…** → **Link another vault…** links it later, or unlinks one). Picking a single vault that isn't
open opens it in addition the same way (**Undo** in the notice keeps it apart); a vault created
while one is open is linked too. Picking a single vault makes it active for the CLI and the
browser, without locking anything; the unlock screen shows the vault you last unlocked directly.
An entry opens, changes and keeps its history in its own vault. Sync, devices, Recently deleted
and Approvals stay per vault: pick the vault in the switcher. Lock and auto-lock close them all.
Only the app follows links, one level deep; the CLI, `riegel run`, the browser and AutoFill open
one vault only. After `riegel rotate-key` on a linked vault its link no longer opens it: the app
says so once and offers **Link again**. Each vault has a small icon (its first letter on a colour from
its name, or a symbol and colour chosen in vault menu → **Vault details…**, which also shows its file).

Whatever opens a vault (its password, Touch ID, a YubiKey touch, the Mac password if enabled) also
opens the vaults linked to it on this device.

### AutoFill on the Mac (Safari and Mac apps)

`macos/bundle.sh` also builds the AutoFill extension (`macos/build-autofill.sh`: Rust for
`aarch64-apple-darwin`, then `macos/RiegelMac.xcodeproj` with Xcode automatic signing for team
BGST57SQUV) and embeds it in `Riegel.app/Contents/PlugIns`. The AutoFill entitlement needs explicit
App IDs (`com.oxidt.riegel`, `com.oxidt.riegel.autofill`): the app is then signed with the profile
Xcode keeps for `com.oxidt.riegel` instead of `macos/embedded.provisionprofile`. If the extension
can't be built or signed, `bundle.sh` warns and bundles the app without it, as before. `APP=…`
builds the bundle somewhere other than `dist/Riegel.app`. After changing `macos/project.yml`:
`xcodegen generate --spec macos/project.yml --project macos`.

It serves the vaults with Touch ID turned on, unlocks them with Touch ID only (one prompt per
vault), and otherwise works like the iPhone's: suggestions, a list with **For This Website** first
and a search, passkey sign-in, saving new passkeys after a confirmation (one sync of at most about
5 seconds), no network for fills.

- Suggestions come from the extension itself: it refreshes them after each unlock it does and after
  saving a passkey (the desktop app doesn't). So they appear after the first use of Riegel's list
  and can be out of date; a stale one is refused (Rust checks the entry again) and the list opens.
- Only vaults in `~/Library/Application Support/riegel/` (the default place) can be reached.

Manual check (Touch ID can't be scripted):

1. `macos/bundle.sh`, then open `dist/Riegel.app` once.
2. System Settings → General → AutoFill & Passwords → AutoFill from: turn on Riegel.
3. Safari, a login form of a site with an entry: the key icon or suggestion shows Riegel; pick
   it, Touch ID; the password is filled. Again from the list (**For This Website**).
4. https://webauthn.io in Safari: register, Riegel asks "Save a passkey …?", **Save**, Touch ID; the
   site reports success. Authenticate: pick the passkey, Touch ID; signed in.
5. A Mac app with a login (e.g. an App Store app's sign-in sheet): Riegel fills it.
6. A vault without Touch ID: the sheet says to turn it on in Riegel, with Cancel.

## Setup (Windows, untested on hardware)

```powershell
cargo build --release -p riegel
target\release\riegel.exe init
target\release\riegel.exe biometric enable      # Windows Hello
target\release\riegel.exe install-host          # manifest + HKCU registry keys (Chrome, Chromium, Edge, Brave)
```

Then `chrome://extensions` → Developer mode → Load unpacked → `extension/dist`.
The extension ID is pinned by the manifest `key`: `dfmemlolfhlgpnibineoehdajbbfdjgj`.

The native host refuses every caller off macOS until it can verify that the caller is a signed
browser, so the extension can't connect on Windows yet. The CLI works.

## Sync

Optional, end-to-end encrypted, through any S3 bucket that honours conditional writes
(AWS S3, RustFS, …). Every device has its own key; nothing secret is ever copied between
devices by hand. In the desktop app: **⋯ → Set up sync…** at the bottom of the sidebar; then the status line
above it shows the last sync (click it to sync now, or on a failure to see what went wrong). Or on the CLI:

```sh
riegel sync init --endpoint https://s3.eu-central-1.amazonaws.com --region eu-central-1 \
  --bucket my-bucket --prefix riegel/ --access-key-id AKIA…   # secret key is prompted for
riegel sync pair            # on a synced device: a one-time pairing code (--qr: as QR code); the app: ⋯ → Connect a device…
riegel sync join            # on the new device: paste it, then type the 6 digits it shows on the first one
riegel sync                 # sync now; `sync status`, `sync off`
riegel sync devices         # list devices; `sync remove-device <name>` cuts one off
```

The protocol, its threat model and the tests behind each claim: [docs/sync-protocol.md](docs/sync-protocol.md).

- Uploaded: one object `<prefix><vault id>.json` with the entries, deletions and the device list,
  encrypted with the current sync key, which is wrapped for each device's public key. Not
  uploaded: the master password, the local key, device private keys, the S3 settings.
- Each device has its own master password and local key; `riegel rotate-key` replaces only that
  local key. `riegel sync rotate` replaces the shared sync key for all devices.
- The pairing code is valid for 10 minutes and one device; it holds no vault key and no S3 secret,
  and nobody joins unless you type the code their screen shows. Pairing transfers the S3 settings
  (credentials included) to the new device, sealed to its key.
- `remove-device` switches everyone else to a new sync key in the same write: the removed device
  can't read anything afterwards. Devices and recovery kits it added are listed and kept unless you
  remove them with it (`--with-added`). It keeps its old copy, and with the bucket's access key it can
  still delete or overwrite the synced copy (the others then report it and change nothing): replace
  the access key at the provider to cut it off completely.
- `riegel sync recovery-kit` prints a string (and QR code) that recovers the vault on a new device
  with `riegel sync recover` when all devices are lost. It is as sensitive as the vault (it holds the
  S3 credentials); it is a device in the list, so remove it like one. Make a new kit after removing a
  device: a device removed after the kit was made can trick a recovery with an old copy.
- `riegel sync repair` replaces a damaged, rolled back or missing synced copy with this device's
  vault, after a typed confirmation. Sync never does that on its own.
- Conflicts are resolved per field: edits of different fields on two devices both survive. Of the
  same field, the edit with the higher revision wins (each edit counts one past the edits its
  device had seen). Only when both have the same revision, because two devices changed it without
  seeing each other's change, does a fixed order of the devices decide, the same on every device
  (the clocks play no part). The other value stays in the history, flagged.
- The endpoint must be `https` (plain `http` only for `localhost`). Redirects are not followed.
- `init` first checks with a test object that the bucket rejects stale conditional writes, and
  refuses otherwise or when the bucket already has this vault. Works without `s3:ListBucket`.
- Vaults synced by an older version upgrade on the first sync of a device with this version; the
  other devices then pair again (their local data stays). On the upgraded device the old shared
  key stays its local key: run `riegel rotate-key` there if an old join string may have leaked.
- `sync off` waits for a running sync, so nothing is uploaded after it returns. It forgets this
  device's sync keys; turn it back on by pairing again.
- `add`, `rm`, `match-mode`, `set-otp`, the desktop app and the browser host sync automatically when
  set up; a failed sync only warns. `passwd` and `rotate-key` stay local.

Sync is per vault: each vault has its own id, keys and remote object. Only the vault in use
syncs. To join a second vault on another device: `riegel vault add Work`, `riegel vault use Work`,
`riegel sync join`. Several vaults may share one bucket and prefix.

## History and Recently deleted

Every change is kept per field, so an older version can be brought back:

```sh
riegel history GitHub              # newest first; --reveal shows the values
riegel restore GitHub --to 2       # makes version 2's values current again
riegel deleted                     # deleted entries and the days left
riegel undelete GitHub
```

In the apps: entry **⋯ → History…** (Mac and iPhone). A version shows name, website, username
and matching; password, one-time code, notes (people keep secrets there too) and fields from a
newer version stay hidden until revealed. **Restore this version** asks first. **Recently deleted** is in the sidebar's **⋯** menu on
the Mac and in the vault menu on the iPhone.

- The 10 newest versions of each field are kept; older ones are dropped.
- A deleted entry stays restorable for 90 days, then it is purged on every device. A purge is
  final: it can't be undone, and an edit made elsewhere later doesn't bring the entry back.
- **Set aside**: changes a sync had to remove from this device (for example values only a removed
  device had, or edits to an entry purged meanwhile) are not deleted but kept on this device for 90
  days, with one notice in the sync status line. They show in the history and in **Set aside** (in
  the same menu, only while there is something), and restoring one brings it back as a normal
  change. Set-aside changes never sync.

## Secrets for agents

Choose **Agent access on this device** in the Mac app for each entry. **Off** is the default.
It excludes the entry from agent access. If you used `riegel run` before per-entry controls, select
**Environment** for each trusted entry after upgrading.
The setting stays in the encrypted local vault. Sync and offline backups exclude it.

### Proxy only

Use the CLI inside the signed Mac app. The active vault must be under
`~/Library/Application Support/riegel/`. Clear `RIEGEL_VAULT` and `RIEGEL_CONFIG_DIR`
before running a request. The broker refuses custom vault paths outside that directory.

Save the token in **Password** without the `Bearer` prefix. Select **Proxy only** and
choose a provider. Allow each action separately. Each API read sends this token to the
displayed host. Allowing one action never authorizes other actions.

Run `riegel capabilities` to see which commands are configured on this Mac.
`riegel capabilities --json` returns the same templates as a JSON array.
Discovery asks for approval and makes no API calls. Supply repository names and
custom targets separately. The list omits entry names, targets, fields and credentials.

**Cloudflare** · `api.cloudflare.com`

Use a Cloudflare user token. **Allow token verification** checks whether the token is
active. **Allow listing zone names** requires Zone Read and returns the first page of
names. A successful verification does not guarantee permission to list zones.

```sh
riegel request cloudflare verify
riegel request cloudflare zones list
```

**GitHub** · `api.github.com`

Use a fine-grained GitHub token limited to one repository. Enter `owner/repo`, then
allow repository details (name, private flag and default branch), issue titles
([Issues read permission](https://docs.github.com/en/rest/issues/issues#get-an-issue)), or both.

```sh
riegel request github repo get acme/shop
riegel request github issue get acme/shop 42
```

**Test connection** runs the saved action after approval and reports only whether it
succeeded. For issue titles, enter an existing issue number first. Check the URL and
vault before approving. **Remove** revokes one action while keeping raw reads blocked.
After changing the token, allow the actions again.

**Temporary approval**

`riegel request` always asks once per call. For repeated reads, keep one CLI process open.

```sh
riegel session --for 15m cloudflare zones list
```

The prompt names the duration and exact read. The first result appears immediately
after approval. Send `run` followed by a newline on stdin for each fresh result.
Close stdin (Ctrl-D in a terminal) to finish. Keep the pipes private. Anyone with
access to them can repeat the read and see its results.

Choose `15m` or `1h`. Access ends after five idle minutes, a failed read,
**Lock Riegel**, a disconnect, or a detected change to the active vault or its
file. The desktop's idle timer is separate. A new process needs fresh approval.
To change the action, path, repository or issue number, start a new session.

**Custom GET**

Enter a trusted lowercase public hostname, an exact path and up to eight scalar JSON
fields. Use dots for nested keys and `[]` once per field to read values from a list.
Click **Bind endpoint** for each path on the same host. For example, the Cloudflare
zone preset uses `success, result[].name` and also works with the original command.

```sh
riegel request api.cloudflare.com GET /client/v4/zones
```

An example result is `{"success":true,"result[].name":["example.com"]}`. Missing fields,
whole objects and unselected arrays fail closed. Results are limited to one response page,
a 1 MiB body and less than 64 KiB of output. Requests use HTTPS on port 443 and accept
no redirects, query strings, wildcards or caller headers.

All requests use the signed app's sandboxed XPC service. Each process checks the other's
signature. The CLI has no fallback that decrypts the token. The broker checks the encrypted
binding after approval, so an unmatched request can still trigger a prompt. Treat returned
data as untrusted. A malicious API can encode credentials in an allowed field.
Exit codes are 1 for request or response errors, 125 for refusal and 126 for failed or cancelled approval.

On this Mac, **Proxy only** blocks `run`, `get`, CLI reveals and password fills in the browser
and AutoFill. Deleting the entry removes the binding. Bind it again after restoring.
**Off** and **Environment** allow ordinary credential reads again. The desktop app can still
manage the token. Older clients and other devices do not enforce this Mac's settings.
Anyone who can run the signed CLI can request an approval. Review each prompt carefully.
The service still runs under your account. Protect your master password and backups.

### Environment

`riegel run` passes the fields you approve directly to a command through its environment.
Each run still needs approval. The command can read, store, or send those values.
The approval shows the command, its fields, working directory, and time limit.
Agent approvals use the same order.

1. The vault's Keychain item, when Touch ID is turned on for it (`riegel biometric enable`): the
   Touch ID sheet, or, when the item allows it (`riegel biometric enable --allow-password`) and no
   sensor is usable (lid closed), the system sheet asking for the Mac login password.
2. When there is no item, or Touch ID can't be used right now: a registered YubiKey that is
   plugged in (`riegel yubikey add`). A window shows the same sentence and `Touch your YubiKey to
   approve.`, with Cancel (or Escape).
3. Otherwise it refuses (125) and says what is missing. Never the master password.

Cancel at any step ends it (126); it never goes on to the next one, and neither does a check that
was made and failed (a finger that didn't match, a wrong Mac password). Only a key that is not
registered for the vault plugged in, or a YubiKey window that can't come to the front, counts as
nothing to ask (125).

```sh
riegel run [--for 10m] --env NAME=ENTRY[:FIELD] [--env …] -- COMMAND [ARGS…]
```

To read an issue in a private GitHub repository, store a fine-grained token for that repository
with read-only Issues permission in the password field of `shop-issues-read`.
[GitHub’s endpoint permissions](https://docs.github.com/en/rest/issues/issues#get-an-issue)

```sh
riegel run --env GH_TOKEN=shop-issues-read -- gh api repos/acme/shop/issues/42 --jq .title
# Riegel is trying to give "shop-issues-read" password as GH_TOKEN from the vault "Personal"
# to "/opt/homebrew/bin/gh api repos/acme/shop/issues/42 --jq .title" in "/Users/me/workspace/shop". Command time limit: 10 minutes.
```

- `ENTRY` is an entry's name exactly as stored (case matters; no partial match; an id is never
  looked up, a name that looks like one is just a name) and must name one entry. `FIELD` is
  `password` (default), `username` or `otp`.
- The program is looked up in `PATH` before the sheet (the first file you may execute); the sheet
  shows that path, and exactly that file is started, with that path as its `argv[0]`. Arguments are
  shown shell-quoted; the working directory as its full path.
- What the sheet shows must be shown exactly, or it is refused before the sheet: the command, the
  folder and a vault path only plain ASCII; entry and vault names only letters, digits (not
  right-to-left scripts) and ASCII punctuation; nowhere `"`. Also refused: a command longer than
  200 characters (put it in a script), a sheet longer than 400. An argument that is not valid UTF-8
  is a usage error (exit 2).
- `--for` takes `<n>s`, `<n>m` or `<n>h`. When it is up, the command's process group and the
  command itself get SIGTERM, and SIGKILL 5 s later; ending after the limit counts as time up. When the command exits, the rest of its group is stopped the same way.
  SIGINT, SIGTERM, SIGHUP and SIGQUIT to `riegel run` are passed on to the group.
- Riegel reads the selected vault fields. Running a command does not change or sync the vault.

Exit codes: the command's own; 122 the command succeeded but output forwarding failed or
didn't finish within five seconds per stream after exit (check the result before retrying);
123 `riegel run` lost track of the command, which may still be
running (it is not signalled); 124 time is up; 125 refused, nothing given (nothing can approve it:
no Touch ID item or no usable sensor, and no registered YubiKey plugged in; an entry name that
isn't exactly one entry, Environment access missing, an empty field, something the approval can't show exactly); 126 not
approved; 127 the program was not found or could not start.

- The entry named is the entry given, and the command shown is the command started.
- Riegel uses your shell's `PATH` to find the program. The command starts with just
  `PATH=/usr/bin:/bin`, a private temporary `HOME` and the approved variables. Both names
  are reserved. Tools that depend on other exported settings
  or helpers outside that path may need explicit arguments.
- Riegel replaces exact copies of approved values with `[REDACTED]` in stdout and stderr.
  It filters each stream separately. Encoded values, pieces split between streams, files and
  network traffic can still expose credentials. Use scoped tokens and trusted commands.
  The time limit stops the command. A copied API key remains usable until it expires or is revoked.
- Keep reading both streams until Riegel exits. A slow reader can lose output after the command
  finishes. A blocked stderr can also delay the warning and exit even after the forwarding timeout.
- Other programs running as you can read the command's environment.
- The copies of the values that `riegel run` hands to the command are not wiped from its memory.
- A command that reads from the terminal is stopped: it runs in its own process group, not the
  terminal's.
- Ctrl-Z suspends `riegel run`, not the command. Two different signals within 50 ms may be passed
  on as one.

What the sheet protects against: it tells you what an agent asked for, so a request you didn't
expect, or one that gives more than the task needs, is visible before anything is released. It is
not a defence against a program already running as you that deliberately races it: such a program
can replace the executable or the vault file while the sheet is open, point `RIEGEL_CONFIG_DIR` at
another registry so a different vault has the name you expect, or change a script the command loads.
The sheet shows the request and does not vouch for the machine it runs on.

- The YubiKey window is an ordinary app window shown by `riegel` itself, not a system sheet; a
  program running as you can draw over it or talk to the key itself.
- The keys are touch only (no PIN): whoever has the key at hand approves.
- A key that stops answering over USB can keep Cancel waiting until the key's own timeout; Ctrl-C
  ends it.
- With `--allow-password`, anyone who knows the Mac login password can open the vault on this Mac.

Every other command that unlocks (e.g. `riegel get`) shows the same window with its own sentence
(`Riegel is trying to read the password of the entry matching "stripe".`) when it uses a YubiKey,
and still falls back to the master password.

Not yet: approving on an Apple Watch. A Magic Keyboard with Touch ID works without changes (it is
Touch ID). Approving on the iPhone with Face ID is planned.

## iPhone

`ios/` holds a SwiftUI app for vaults synced from the Mac. Build and test steps,
and the manual checks for camera, Face ID and devices, are in [ios/README.md](ios/README.md).

Connect it from the Mac: **⋯ → Connect a device…** in the desktop app's sidebar, or `riegel sync pair --qr`.
On the phone: Connect to Your Vault → scan the code (or paste it), name the iPhone and choose its
master password, then type the six digits the phone shows on the Mac.

- The phone has its own master password and optional Face ID (local key in the Keychain, this device
  only, current biometric enrollment). It syncs after unlock, after each change, on pull to refresh and
  when it returns to the foreground; it locks after a minute in the background.
- Removed on the Mac: the phone keeps its entries and says so; it can stay offline, and deletes the
  vault only when you choose that. The vault menu lists the devices (read-only).
- A real phone can't reach `localhost`: the vault must sync to an HTTPS bucket the phone can reach.
- After connecting a vault a short setup offers Face ID, then AutoFill (iOS 18 asks with a system
  prompt, iOS 17 opens Settings); it comes once more after an unlock while AutoFill is off.
- AutoFill (passwords and passkeys in Safari and apps): turn on Riegel under Settings → General →
  AutoFill & Passwords (vault menu → **AutoFill…** shows the state and turns it on). It serves the vaults
  with Face ID turned on and unlocks them with Face ID only, never the master password. Suggestions
  list matching logins and passkeys; the sheet also searches all entries. New passkeys are saved after
  a confirmation and synced right away if that takes less than about 5 seconds.
- Not yet: approving or removing devices from the phone, recovery kits on the phone, iPad,
  setting up sync from the phone.
- Entries keep fields a newer version added, so phone and Mac can update at different times.

## Development

```
crates/riegel-core      vault format & logic (Argon2id KDF, AES-256-GCM via oxidt-crypto), sync merge, password generator
crates/riegel-platform  vault path + biometric keystore (Touch ID / Windows Hello), S3 sync transport
crates/riegel-ffi       UniFFI bridge for the iPhone app (thin, blocking API over core + platform)
crates/riegel-desktop   Dioxus desktop vault manager, styled with oxidt-ui (`css.sh` → assets/app.css)
crates/riegel           binary: no args → desktop UI; subcommands → CLI; browser → native host
extension/       MV3 extension (Chrome, Brave, Edge, Arc, …)
macos/           Info.plist, entitlements, bundle.sh → dist/Riegel.app
ios/             SwiftUI iPhone app (xcodegen), see ios/README.md
```


```sh
source scripts/dev-env.fish     # (or dev-env.sh) sandbox: temp config dir, no Touch ID/YubiKey; riegel-dev = debug build
scripts/check.sh                # fmt, clippy, tests (+ S3 tests when RustFS is up), extension, Mac AutoFill (unsigned); --ios adds the simulator tests
ios/scripts/run.sh sim          # build Rust + app, run it on a simulator (`device`: the paired iPhone)
scripts/desktop-shots.sh        # desktop app states → docs/screenshots/desktop (temp vaults, local RustFS)
```

The screenshots are headless-Chrome renders of the app's own page (debug builds can drive and dump
it, see `crates/riegel-desktop/src/dev.rs`), so they work with a locked screen.

## Desktop styling

The UI uses the [oxidt-ui](https://github.com/oxidt/oxidt-ui) theme (pinned git dependency) compiled
with Tailwind v4. After changing classes in `crates/riegel-desktop/src`:

```sh
cd crates/riegel-desktop && bun install && ./css.sh   # rewrites assets/app.css (committed)
```

## Security model

- Local key (random, per device) encrypts the vault file; master password (Argon2id, 64 MiB) wraps it.
  Sync uses separate shared sync keys wrapped per device (see [docs/sync-protocol.md](docs/sync-protocol.md)).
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

### Passkeys

- One passkey per entry, in its `passkey` field: synced, merged and kept in the history like any
  field. `riegel-core` (`passkey.rs`) owns the format, described in
  [docs/sync-protocol.md](docs/sync-protocol.md) ("Ops").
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

#### Manual browser check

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
