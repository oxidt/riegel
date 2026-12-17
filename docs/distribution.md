# Mac and Chromium distribution

The Mac build targets Apple silicon on macOS 14 or newer. Keep the existing
development remote. Public downloads and the update feed belong to
[oxidt/riegel releases](https://github.com/oxidt/riegel/releases).
The scripts leave the artifacts on this Mac. Publishing is a separate step.

## Local preview

Run on a Mac with Xcode signing set up for the Riegel team, Rust and Bun.

```sh
macos/release.sh preview
```

Look in `dist/preview/v<version>-<build>/` for the DMG, unpacked extension ZIP
and SHA256SUMS. The preview uses Apple Development signing, includes AutoFill
and omits Sparkle. Use it only on a development Mac.

1. Open the DMG, drag Riegel to Applications, eject the disk and launch the app.
2. Open Chrome, Brave or Edge once. In the Mac app choose **Riegel → Connect Browsers…**.
   Confirm registration. This replaces any previous Riegel host registration with
   this app's path. Repeat if you move it.
3. Extract the unpacked ZIP into a permanent folder. In the browser's extension
   manager enable developer mode and select **Load unpacked**. Choose the folder
   containing manifest.json. If already loaded, reload and refresh the test tab.
4. Create a test vault, save a test login in the popup and check it in the Mac app.

## Prepare a public build

- Increment `CFBundleVersion` for every release in `macos/Info.plist`.
  Use three numeric parts for `CFBundleShortVersionString` and an integer build
  number. Both the app and AutoFill use these values. The fourth part of the
  packaged extension version is the build number.
- Run `extension/package.sh` to build both ZIPs without signing a Mac app.
  Upload only `dist/extension/Riegel-webstore-*.zip` to the
  [Chrome Web Store dashboard](https://developer.chrome.com/docs/extensions/reference/manifest/key).
  The first draft gets an item ID. Keep using that listing. Supply its ID to
  the Mac release build so only that extension is registered. Store updates
  go through the store. Local unpacked builds retain the development ID.
- Install a **Developer ID Application** signing certificate for team
  `BGST57SQUV`. Xcode must be able to export Developer ID profiles for both
  `com.oxidt.riegel` and `com.oxidt.riegel.autofill`. Configure a
  [notarytool Keychain profile](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow).
- On the signing Mac, set up the [Sparkle signing key](https://sparkle-project.org/documentation/)
  once. Keep its private key in the Keychain and back it up securely. The same
  key must be available on subsequent releases.

```sh
sparkle=$(macos/sparkle.sh)
"$sparkle/bin/generate_keys" --account com.oxidt.riegel
```

The following command submits the signed DMG to Apple's notary service.
Set the environment values to the real item ID and local profile name.

```sh
export RIEGEL_STORE_ID='<32-letter Chrome Web Store item ID>'
export RIEGEL_NOTARY_PROFILE='<notarytool profile name>'
macos/release.sh release
```

The release directory appears under `dist/releases/v<version>-<build>/` after
signing, notarization, stapling, Gatekeeper assessment and feed signing.
Run `shasum -a 256 -c SHA256SUMS` from that directory. Check an install on
a second Mac and test the extension from the store listing.

## Publish and verify

The public GitHub repository needs an initial commit before the first release.
Create a draft release using the **exact directory name** as its tag (for example
`v0.1.0-1`). Attach the DMG, `appcast.xml` and `SHA256SUMS` unchanged. Publish it
as the latest stable release when ready. Keep the tag and artifact names stable.

Sparkle reads [the latest signed feed](https://github.com/oxidt/riegel/releases/latest/download/appcast.xml).
Each enclosure points to a versioned DMG under the matching tag. The desktop app
asks for permission on its second launch. Users can opt into automatic installation
or choose **Riegel → Check for Updates…**. Test an upgrade from the previous release
and confirm the vault and browser connection still work. The CLI, native host and
AutoFill extension never start update checks.
