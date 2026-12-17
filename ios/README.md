# Riegel for iPhone

SwiftUI app over the Rust vault (`crates/riegel-ffi`, UniFFI). It joins a vault that already syncs
from your Mac; it can't create a vault or set up sync itself.

## Build

```sh
ios/scripts/build-rust.sh          # Rust for iPhone + simulator → ios/Generated (bindings, xcframework)
cd ios && xcodegen generate        # only after changing project.yml; Riegel.xcodeproj is committed
open Riegel.xcodeproj              # scheme Riegel
```

`PROFILE=debug ios/scripts/build-rust.sh` builds faster while iterating. Re-run the script after any
change to the Rust crates.

**On a device:** select your iPhone in Xcode and run. Signing is automatic (team `BGST57SQUV`,
bundle ids `com.oxidt.riegel.ios` and `com.oxidt.riegel.ios.autofill` for the AutoFill extension).
The first device build registers the extension's App ID, the App Group `group.com.oxidt.riegel` and
the AutoFill Credential Provider capability for both targets: build from Xcode once (signed in with an
admin account of the team), or pass `-allowProvisioningUpdates` to `xcodebuild`. If Xcode reports a
missing capability, add App Groups (`group.com.oxidt.riegel`) and AutoFill Credential Provider to both
App IDs in the developer portal. Simulator builds need none of this.

**A real phone can't reach `localhost`.** The vault must sync to an HTTPS bucket the phone can reach
(AWS S3, R2, a RustFS behind TLS, …) before the QR code works on a device. Plain `http` is only
accepted for `localhost`, which only the simulator shares with the Mac.

## Connect a vault

On the Mac, with the vault synced (`riegel sync init` or **⋯ → Set up sync…** in the app): **⋯ → Connect
a device…** in the desktop app's sidebar, or `riegel sync pair --qr`. On the iPhone: scan or paste the code,
name this iPhone, choose its master password, then type the six digits it shows on the Mac. The
phone keeps a removed vault until you delete it yourself.

## Tests

```sh
cargo test -p riegel-ffi                                     # bridge on the host
RIEGEL_TEST_S3_ENDPOINT=http://localhost:9000 cargo test -p riegel-ffi   # + sync against RustFS
ios/scripts/test-sim.sh     # simulator: bridge + Mac↔iPhone interop + UI walkthrough + screenshots
```

`test-sim.sh` needs RustFS on `localhost:9000` (bucket `riegel`) and `ios/Generated`. It pairs the
simulator through `riegel sync pair` (the digits travel back through a file and a FIFO), then
removes it on the Mac and checks the removed state. It uses temp
directories only; the Mac side runs the debug CLI with `RIEGEL_CONFIG_DIR` and `RIEGEL_PASSWORD`.
Pairing codes reach the tests as files in a private temp directory (`TEST_RUNNER_RIEGEL_OFFER_FILE`
etc. carry the paths), never in arguments or logs; the run fails if one appears in the log. Screenshots land in `docs/screenshots/`.

## Manual checks (not covered by the simulator)

Pairing (real iPhone, HTTPS bucket):
- [ ] Mac: **⋯ → Connect a device…** (sidebar footer) shows a QR code and a countdown; also `riegel sync pair --qr`
      in a terminal of at least 93×47 characters for the longest settings.
- [ ] iPhone: Connect to Your Vault → Scan QR Code asks for camera access once and reads the code
      in a light and a dark theme; pasting the text (Copy as text on the Mac) works too.
- [ ] Device name (prefilled with the iPhone's name), master password and confirmation come before
      anything is sent; then the six digits appear large, grouped 3+3, with a countdown.
- [ ] Mac: "<name> wants to join"; a wrong code shows the attempts left; the right one connects,
      the phone shows the vault unlocked; the Mac says "connected".
- [ ] Reject on the Mac → the phone says the Mac refused; Cancel on the phone → back to the start.
- [ ] An old `riegel-sync-1.` string or a `riegel-recovery-1.` kit gives its own message.
- [ ] Denying camera access shows "Camera Unavailable"; pasting still works.

Removal:
- [ ] Mac: ⋯ → Sync settings and devices… → Remove… on the iPhone lists who keeps access; confirm.
- [ ] iPhone: the banner "This iPhone was removed from sync. Your entries are still here."; Keep
      Offline stops syncing; Delete from iPhone… asks once more before deleting.
- [ ] Vault menu → Devices shows the list (read-only) and this iPhone's status.

History (the simulator walkthrough covers editing twice, restoring the first version and Recently
Deleted; these need two devices):
- [ ] Change the same password on the Mac and the phone while offline, then sync both: one value
      wins on both; entry ⋯ → History… shows the other flagged "also changed on <device>".
- [ ] A version's password and one-time code stay hidden until revealed and hide again like the
      detail view; copying clears after about a minute.
- [ ] A sync that sets changes aside shows one line in the status bar with Show → Set Aside;
      the vault menu lists Set Aside only while there is something in it.

Face ID (the simulator walkthrough covers turning it on, a tap to unlock, the launch prompt and no
prompt after a manual lock, with a simulated face; the items below need a real device):
- [ ] After connecting, the setup sheet's "Unlock with Face ID" stores the key; the next unlock asks
      for Face ID only.
- [ ] Cancel Face ID → the password field works.
- [ ] Add a new face in Settings → Face ID: the next unlock says Face ID was turned off and asks
      for the password (the Keychain item is bound to the current enrollment).
- [ ] `riegel sync rotate` on the Mac: the phone follows on its next sync, Face ID still unlocks.

Device:
- [ ] Installs and runs with automatic signing; connects to an HTTPS bucket.
- [ ] App switcher shows the cover, not the vault; after more than a minute in the background the
      app is locked.
- [ ] A copied password pastes in another app on the same phone, not on the Mac (local only), and
      is gone after about a minute.

AutoFill (the simulator tests cover the storage move, the identities and the vault choice; the rest
needs a real iPhone with Face ID):
1. Update from a build without AutoFill: the vaults are still there after launch; unlock once with
   Face ID. Vault menu → AutoFill… lists that vault as "Available" (before that unlock: "Needs Face ID").
2. AutoFill… → Open AutoFill Settings lands on the AutoFill provider settings; turn on Riegel; back
   in Riegel the screen says "On".
3. Safari, a login page of an entry: the QuickType bar suggests it; tap → Face ID → filled. The key
   icon → Riegel shows "For This Website" first; search finds another entry; picking it fills it.
4. An app with a login (one whose site matches an entry): the same fill from the keyboard bar.
5. https://webauthn.io: register a username with Riegel as the passkey provider → the sheet says
   "Save a passkey for webauthn.io as <name> in <vault>" → Save → Face ID → success. The entry shows
   the Passkey row in the app; on the Mac it appears after its next sync (the sheet syncs once, ≤ 5 s).
6. webauthn.io: Authenticate → the passkey is offered → Face ID → "success". Register the same name
   again: refused (iOS 18 and later: the system says a passkey exists).
7. Entry ⋯ → Remove Passkey… asks once; afterwards the passkey is no longer suggested.
8. Turn Face ID off for the vault: its suggestions disappear; a second vault's stay. Cancel Face ID
   in the sheet: nothing is filled.
9. Two vaults with Face ID: the list sheet asks Face ID once for both.
10. Memory: with the real (largest) vault, open the sheet several times (list, fill, passkey). The
    sheet must never close by itself during the unlock; if it does, Xcode → Window → Devices and
    Simulators → View Device Logs shows a `RiegelAutoFill` jetsam report (the worst-case 9.5 MiB vault
    peaks at about 47 MiB in Rust during unlock, measured on the Mac).

Setup sheet (the simulator walkthrough covers Not Now on the Face ID step, the one-time sheet after an
unlock, and "still off"; UI tests never call the system, so these need a real iPhone with AutoFill off):
1. iOS 18 or later, connect a vault: Face ID → Unlock with Face ID → AutoFill → Turn On AutoFill shows
   the system prompt; accept → the sheet closes; vault menu → AutoFill… says "On" and Safari suggests
   the vault's logins (identities pushed by the app, no Settings detour).
2. Same, decline the prompt: the sheet says AutoFill is still off and offers Open AutoFill Settings.
3. iOS 17 (if a device is available): Turn On AutoFill opens the provider settings; turn on Riegel and
   come back → the sheet closes; come back with it off → "still off".
4. Update from a build without the setup sheet, AutoFill off: the first unlock (also the automatic
   Face ID unlock at launch) shows the sheet once (Face ID first if the vault has none). Not Now, then lock, unlock and relaunch: it never comes back
   by itself; vault menu → AutoFill… still offers Turn On AutoFill (and Turn On Face ID for a vault
   without it).
5. Vault menu → Connect Another Vault…: after connecting, the setup sheet opens for the new vault.
