#!/bin/bash
# Builds the Rust library and the app, installs it and launches it:
#
#   ios/scripts/run.sh sim       on a simulator: SIMULATOR_ID, else the booted one, else
#                                an iPhone 17 Pro; boots it when needed
#   ios/scripts/run.sh device    on a physical iPhone: DEVICE_ID, else the only
#                                paired iPhone that is available; never guesses
#                                between several
#
# PROFILE=debug (default) or PROFILE=release for the Rust library.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

MODE="${1:-}"
BUNDLE_ID=com.oxidt.riegel.ios
DERIVED="$ROOT/ios/build"
export PROFILE="${PROFILE:-debug}"

case "$MODE" in
sim)
  DEVICE="${SIMULATOR_ID:-$(xcrun simctl list devices booted | sed -n 's/^ *iPhone.*(\([0-9A-F-]\{36\}\)) (Booted).*/\1/p' | head -1)}"
  if [[ -z "$DEVICE" ]]; then
    DEVICE="$(xcrun simctl list devices available | sed -n 's/^ *iPhone 17 Pro (\([0-9A-F-]*\)).*/\1/p' | head -1)"
    [[ -n "$DEVICE" ]] || { echo "no booted iPhone simulator and no iPhone 17 Pro to boot" >&2; exit 1; }
  fi
  # However it was chosen (SIMULATOR_ID too): boot it if needed and wait until it is up.
  if ! xcrun simctl list devices | grep -q "($DEVICE) (Booted)"; then
    echo "Booting simulator $DEVICE"
    xcrun simctl boot "$DEVICE"
  fi
  xcrun simctl bootstatus "$DEVICE" >/dev/null
  echo "Will build the Rust library ($PROFILE) and the app, then install and launch it on simulator $DEVICE."
  ios/scripts/build-rust.sh
  xcodebuild build -project ios/Riegel.xcodeproj -scheme Riegel -configuration Debug \
    -destination "id=$DEVICE" -derivedDataPath "$DERIVED" -quiet
  # Shows the window when the Simulator app is installed; the app runs without it too.
  open -b com.apple.iphonesimulator --args -CurrentDeviceUDID "$DEVICE" 2>/dev/null ||
    echo "(Simulator app not found: the app runs, but there is no window to watch it)"
  xcrun simctl install "$DEVICE" "$DERIVED/Build/Products/Debug-iphonesimulator/Riegel.app"
  xcrun simctl launch "$DEVICE" "$BUNDLE_ID"
  ;;
device)
  DEVICE="${DEVICE_ID:-}"
  if [[ -z "$DEVICE" ]]; then
    JSON="$(mktemp)"
    trap 'rm -f "$JSON"' EXIT
    xcrun devicectl list devices --json-output "$JSON" >/dev/null
    # Physical, paired, available iPhones: "UDID<TAB>name" per line.
    PHONES="$(python3 -c '
import json, sys
for d in json.load(open(sys.argv[1]))["result"]["devices"]:
    hw, conn, props = d.get("hardwareProperties", {}), d.get("connectionProperties", {}), d.get("deviceProperties", {})
    if hw.get("reality") == "physical" and hw.get("deviceType") == "iPhone" \
            and conn.get("pairingState") == "paired" and props.get("bootState") == "booted":
        print(hw["udid"] + "\t" + props["name"])
' "$JSON")"
    COUNT="$(grep -c . <<<"$PHONES" || true)"
    if [[ "$COUNT" != 1 ]]; then
      echo "Found $COUNT paired iPhones; set DEVICE_ID to one of them:" >&2
      [[ -n "$PHONES" ]] && sed 's/^/  /' <<<"$PHONES" >&2
      exit 1
    fi
    DEVICE="$(cut -f1 <<<"$PHONES")"
    echo "Using the only paired iPhone: $(cut -f2 <<<"$PHONES") ($DEVICE)"
  fi
  echo "Will build the Rust library ($PROFILE) and the app, then install and launch it on the device $DEVICE."
  ios/scripts/build-rust.sh
  xcodebuild build -project ios/Riegel.xcodeproj -scheme Riegel -configuration Debug \
    -destination "id=$DEVICE" -derivedDataPath "$DERIVED" -allowProvisioningUpdates -quiet
  xcrun devicectl device install app --device "$DEVICE" "$DERIVED/Build/Products/Debug-iphoneos/Riegel.app"
  xcrun devicectl device process launch --device "$DEVICE" "$BUNDLE_ID"
  ;;
*)
  echo "usage: ios/scripts/run.sh sim|device   (PROFILE=release for an optimized Rust library)" >&2
  exit 2
  ;;
esac
