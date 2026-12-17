#!/bin/bash
# Builds the Mac AutoFill extension and XPC broker: riegel-ffi for aarch64-apple-darwin
# and its Swift bindings into macos/Generated (git-ignored), then the Xcode
# project into macos/build.
#   macos/build-autofill.sh            signed (Xcode automatic signing; may
#                                      register App IDs and fetch profiles)
#   macos/build-autofill.sh --test     unsigned compile check + unit tests
# Prints the built host app; bundle.sh takes the .appex and the app's
# profile from it. Xcode registers what it builds with LaunchServices and
# pluginkit: undone at the end, so only bundle.sh's Riegel.app is discovered.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
TEST=0
[[ "${1:-}" == --test ]] && TEST=1
export MACOSX_DEPLOYMENT_TARGET=14.0
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
OUT="$ROOT/macos/Generated"
mkdir -p "$OUT/Headers"
# The host library carries the UniFFI metadata; the generator is the locked version.
cargo build -q --locked -p riegel-ffi --lib
cargo run -q --locked -p riegel-ffi --features bindgen --bin riegel-bindgen -- \
  generate --library "$TARGET_DIR/debug/libriegel_ffi.dylib" \
  --language swift --metadata-no-deps --out-dir "$OUT" --no-format
cp "$OUT/RiegelCoreFFI.h" "$OUT/Headers/"
cp "$OUT/RiegelCoreFFI.modulemap" "$OUT/Headers/module.modulemap"
cargo build -q --locked -p riegel-ffi --lib --target aarch64-apple-darwin --release
rm -rf "$OUT/RiegelCore.xcframework"
xcodebuild -create-xcframework -library "$TARGET_DIR/aarch64-apple-darwin/release/libriegel_ffi.a" \
  -headers "$OUT/Headers" -output "$OUT/RiegelCore.xcframework" >/dev/null

HOST="$ROOT/macos/build/Build/Products/Release/RiegelAutoFillHost.app"
unregister() {
  # Silent: bundle.sh reads the host path from the last line of stdout.
  pluginkit -r "$HOST/Contents/PlugIns/RiegelAutoFill.appex" >/dev/null 2>&1 || true
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
    -u "$HOST" >/dev/null 2>&1 || true
}
trap unregister EXIT
ARGS=(-project macos/RiegelMac.xcodeproj -scheme RiegelAutoFillHost -configuration Release
  -derivedDataPath macos/build -quiet
  "MARKETING_VERSION=$(plutil -extract CFBundleShortVersionString raw macos/Info.plist)"
  "CURRENT_PROJECT_VERSION=$(plutil -extract CFBundleVersion raw macos/Info.plist)")
if [[ "${1:-}" == --distribution ]]; then
  # Export the whole Xcode container to provision and sign both App IDs.
  archive="$ROOT/macos/build/Riegel.xcarchive"
  export_dir="$ROOT/macos/build/developer-id"
  xcodebuild "${ARGS[@]}" -allowProvisioningUpdates -archivePath "$archive" archive
  xcodebuild -quiet -exportArchive -allowProvisioningUpdates -archivePath "$archive" \
    -exportPath "$export_dir" -exportOptionsPlist macos/ExportOptions.plist
  HOST="$export_dir/RiegelAutoFillHost.app"
  test -f "$HOST/Contents/embedded.provisionprofile"
elif [[ $TEST == 1 ]]; then
  xcodebuild "${ARGS[@]}" CODE_SIGNING_ALLOWED=NO test
else
  xcodebuild "${ARGS[@]}" -allowProvisioningUpdates build
fi
broker="$HOST/Contents/XPCServices/RiegelBroker.xpc/Contents/MacOS/RiegelBroker"
test -x "$broker"
# Rust looks up LAContext by name, so a missing framework can pass the linker.
if ! otool -L "$broker" | grep -F '/LocalAuthentication.framework/' >/dev/null; then
  echo "RiegelBroker is missing LocalAuthentication" >&2
  exit 1
fi
echo "$HOST"
