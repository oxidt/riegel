# Development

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
