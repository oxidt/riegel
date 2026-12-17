#!/usr/bin/env bash
# Builds dist/Riegel.app: release binary + Info.plist + provisioning profile, signed
# with the keychain entitlement needed for Touch ID-protected Keychain items.
#   RIEGEL_PROFILE=path/to/profile.provisionprofile macos/bundle.sh
# With the AutoFill extension (macos/build-autofill.sh) the app is signed with
# the profile Xcode keeps for com.oxidt.riegel, which carries the AutoFill
# entitlement; if the extension can't be built, the app is bundled as before.
#   APP=/tmp/Test/Riegel.app macos/bundle.sh    (somewhere other than dist/)
set -euo pipefail
cd "$(dirname "$0")/.."

IDENTITY="${RIEGEL_SIGN_IDENTITY:-Apple Development}"
PROFILE="${RIEGEL_PROFILE:-macos/embedded.provisionprofile}"
APP="${APP:-dist/Riegel.app}"
ENTITLEMENTS=macos/riegel.entitlements

TIMESTAMP=--timestamp=none
if [[ "${1:-}" == --distribution ]]; then
  IDENTITY="Developer ID Application"
  TIMESTAMP=--timestamp
fi

cargo build --locked --release -p riegel
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/riegel "$APP/Contents/MacOS/riegel"
cp macos/Info.plist "$APP/Contents/Info.plist"
cp macos/Riegel.icns "$APP/Contents/Resources/Riegel.icns"
if HOST="$(macos/build-autofill.sh "${1:-}" | tail -1)"; then
  # Xcode signed the extension (its own entitlements and profile); copied as is.
  mkdir -p "$APP/Contents/PlugIns"
  cp -R "$HOST/Contents/PlugIns/RiegelAutoFill.appex" "$APP/Contents/PlugIns/"
  mkdir -p "$APP/Contents/XPCServices"
  cp -R "$HOST/Contents/XPCServices/RiegelBroker.xpc" "$APP/Contents/XPCServices/"
  PROFILE="$HOST/Contents/embedded.provisionprofile"
  ENTITLEMENTS="$(mktemp)"
  trap 'rm -f "$ENTITLEMENTS"' EXIT
  cp macos/riegel.entitlements "$ENTITLEMENTS"
  /usr/libexec/PlistBuddy -c \
    "Add :com.apple.developer.authentication-services.autofill-credential-provider bool true" "$ENTITLEMENTS"
else
  if [[ "${1:-}" == --distribution ]]; then exit 1; fi
  echo "warning: Mac extensions not built — AutoFill and riegel request are unavailable" >&2
fi
if [[ -f "$PROFILE" ]]; then
  cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
else
  echo "warning: no provisioning profile at $PROFILE — keychain entitlement will be rejected" >&2
fi
if [[ "${1:-}" == --distribution ]]; then
  macos/embed-updater.sh "$APP" "$IDENTITY"
fi
codesign --force --options runtime "$TIMESTAMP" \
  --entitlements "$ENTITLEMENTS" --sign "$IDENTITY" "$APP"
codesign --verify --strict "$APP"

# Verify both final signatures after embedding. Xcode can add entitlements
# during signing, including debugger access on development builds.
broker="$APP/Contents/XPCServices/RiegelBroker.xpc"
if [[ -d "$broker" ]]; then
  verify_peer() {
    local requirement='anchor apple generic and certificate leaf[subject.OU] = "BGST57SQUV" and !entitlement["com.apple.security.get-task-allow"] and entitlement["keychain-access-groups"] = "BGST57SQUV.com.oxidt.riegel"'
    codesign --verify --strict -R="$requirement and identifier \"$2\"" "$1"
    codesign --display --verbose=4 "$1" 2>&1 | grep -F '(runtime)' >/dev/null
  }
  verify_peer "$APP" com.oxidt.riegel
  verify_peer "$broker" com.oxidt.riegel.broker
  sandbox=$(codesign --display --entitlements - --xml "$broker" | plutil -extract 'com\.apple\.security\.app-sandbox' raw -)
  [[ "$sandbox" == true ]] || { echo "RiegelBroker needs App Sandbox" >&2; exit 1; }
fi
echo "$APP/Contents/MacOS/riegel"
