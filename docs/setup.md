# Set up Riegel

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

## Windows CLI

```powershell
cargo build --release -p riegel
target\release\riegel.exe init
target\release\riegel.exe biometric enable
```

Windows Hello remains untested on hardware. Browser integration requires macOS.
Registering the native host on Windows cannot enable browser access.

## iPhone

`ios/` holds a SwiftUI app for vaults synced from the Mac. Build and test steps,
and the manual checks for camera, Face ID and devices, are in [ios/README.md](../ios/README.md).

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
