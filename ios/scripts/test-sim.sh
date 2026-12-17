#!/bin/bash
# End-to-end test on the iOS simulator against a local S3 (RustFS at
# localhost:9000 by default): the Mac CLI and the iPhone app share synced
# vaults. Runs the unit tests (bridge + interop) and the UI walkthrough,
# saving screenshots to ios/docs/screenshots.
#
# Needs ios/Generated (ios/scripts/build-rust.sh) and a running RustFS with a
# bucket `riegel`. Uses only temp directories: never the real vault, registry
# or Keychain. Join strings go from the CLI's stdout into files in a private
# temp directory; tests get the file paths, never the strings.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

S3="${RIEGEL_TEST_S3_ENDPOINT:-http://localhost:9000}"
BUCKET=riegel
DEVICE="${SIMULATOR_ID:-$(xcrun simctl list devices available | sed -n 's/^ *iPhone 17 Pro (\([0-9A-F-]*\)).*/\1/p' | head -1)}"
[[ -n "$DEVICE" ]] || { echo "no iPhone 17 Pro simulator" >&2; exit 1; }
SHOTS="$ROOT/ios/docs/screenshots"

WORK="$(mktemp -d)"
chmod 700 "$WORK"
umask 077
PREFIX="riegel-ios-test-$(uuidgen | tr 'A-Z' 'a-z')/"
VAULT_IDS=()
PAIR_PIDS=()
BOOTED_HERE=0
# Face ID enrollment before this run (empty: not read yet), restored on exit,
# so a simulator someone already had running keeps its state.
INITIAL_ENROLL=

# SigV4 credentials for curl come from a file, not argv.
printf 'user = "rustfsadmin:rustfsadmin"\n' > "$WORK/curl.cfg"
s3curl() { curl -sS -K "$WORK/curl.cfg" --aws-sigv4 "aws:amz:us-east-1:s3" "$@"; }

cleanup() {
  for p in ${PAIR_PIDS[@]+"${PAIR_PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
  for id in ${VAULT_IDS[@]+"${VAULT_IDS[@]}"}; do
    s3curl -X DELETE -o /dev/null "$S3/$BUCKET/$PREFIX$id.json" || true
  done
  rm -rf "$WORK"
  if [[ -n "$INITIAL_ENROLL" ]]; then enroll "$INITIAL_ENROLL" 2>/dev/null || true; fi
  if [[ $BOOTED_HERE == 1 ]]; then
    xcrun simctl status_bar "$DEVICE" clear || true
    xcrun simctl shutdown "$DEVICE" || true
  fi
}
trap cleanup EXIT

cargo build -q -p riegel
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
RIEGEL="$TARGET_DIR/debug/riegel"

# The Mac: debug CLI, temp registry, RIEGEL_PASSWORD answers every prompt
# (master password, entry password, one-time code key, S3 secret).
mac() { RIEGEL_CONFIG_DIR="$WORK/mac" RIEGEL_PASSWORD=rustfsadmin "$RIEGEL" "$@"; }
vault_id() { mac sync status | sed -n 's/^vault id: *//p'; }
etag() { s3curl -I "$S3/$BUCKET/$PREFIX$1.json" | tr -d '\r' | sed -n 's/^[Ee][Tt]ag: *//p'; }
# pair NAME: `riegel sync pair` for the active Mac vault in the background;
# its code lands in $WORK/offer-NAME.txt, the digits the test writes into
# $WORK/code-NAME.txt are fed to it. PAIR_PIDS collects what to wait for.
pair() {
  local name=$1
  rm -f "$WORK/code-$name.txt" "$WORK/fifo-$name"
  mkfifo "$WORK/fifo-$name"
  mac sync pair < "$WORK/fifo-$name" > "$WORK/offer-$name.txt" 2> "$WORK/pair-$name.log" &
  PAIR_PIDS+=("$!")
  ( exec 3> "$WORK/fifo-$name"
    for _ in $(seq 1200); do [[ -s "$WORK/code-$name.txt" ]] && break; sleep 0.5; done
    cat "$WORK/code-$name.txt" >&3 2>/dev/null || true ) &
  PAIR_PIDS+=("$!")
  for _ in $(seq 100); do grep -q '^riegel-pair-1\.' "$WORK/offer-$name.txt" && return 0; sleep 0.2; done
  echo "FAILED: no pairing code for $name" >&2; sed 's/^/  pair: /' "$WORK/pair-$name.log" >&2; exit 1
}
pairs_done() {
  for p in ${PAIR_PIDS[@]+"${PAIR_PIDS[@]}"}; do wait "$p" || { echo "FAILED: riegel sync pair" >&2; exit 1; }; done
  PAIR_PIDS=()
}
check() { if ! grep -q "$2" <<<"$1"; then echo "FAILED: expected '$2' in: $1" >&2; exit 1; fi; }
check_not() { if grep -q "$2" <<<"$1"; then echo "FAILED: unexpected '$2' in: $1" >&2; exit 1; fi; }

echo "== Mac: vault Personal with entries, synced to $S3/$BUCKET/$PREFIX"
mac init >/dev/null
mac add GitHub --url https://github.com -u octocat --otp --generate >/dev/null 2>&1
mac add Mail --url mail.example.com -u me@example.com --generate >/dev/null 2>&1
mac sync init --endpoint "$S3" --region us-east-1 --bucket "$BUCKET" --prefix "$PREFIX" --access-key-id rustfsadmin >/dev/null 2>&1
PERSONAL_ID="$(vault_id)"
VAULT_IDS+=("$PERSONAL_ID")

if [[ "$(xcrun simctl list devices | grep "$DEVICE")" != *Booted* ]]; then
  xcrun simctl boot "$DEVICE"
  BOOTED_HERE=1
fi
xcrun simctl bootstatus "$DEVICE" >/dev/null
xcrun simctl status_bar "$DEVICE" override --time 9:41 --batteryState charged --batteryLevel 100 --cellularBars 4 --wifiBars 3
# Face ID: enroll a (simulated) face; the UI test makes checks match.
enroll() {
  xcrun simctl spawn "$DEVICE" notifyutil -s com.apple.BiometricKit.enrollmentChanged "$1"
  xcrun simctl spawn "$DEVICE" notifyutil -p com.apple.BiometricKit.enrollmentChanged
}
enrolled() {
  xcrun simctl spawn "$DEVICE" notifyutil -g com.apple.BiometricKit.enrollmentChanged | awk '{print $NF}'
}
INITIAL_ENROLL="$(enrolled)"
[[ "$INITIAL_ENROLL" =~ ^[0-9]+$ ]] || { echo "cannot read the Face ID enrollment of $DEVICE" >&2; INITIAL_ENROLL=; exit 1; }
enroll 1

# Runs xcodebuild test; then every named test must have passed (a skip,
# e.g. from a broken hand-over, fails the run).
xctest() {
  local must=() args=()
  while [[ $# -gt 0 ]]; do
    if [[ $1 == --must-pass ]]; then must+=("$2"); shift 2; else args+=("$1"); shift; fi
  done
  : > "$WORK/run.log"
  set +e
  xcodebuild test-without-building -project ios/Riegel.xcodeproj -scheme Riegel -destination "id=$DEVICE" \
    -derivedDataPath ios/build -collect-test-diagnostics never "${args[@]}" > "$WORK/run.log" 2>&1
  local status=$?
  set -e
  grep -E "Test Case .*(passed|failed|skipped)|error:|\*\* TEST" "$WORK/run.log" || true
  # Pairing codes, recovery kits and old join strings must never reach the logs.
  if grep -qE "riegel-(sync|pair|recovery)-1\.[A-Za-z0-9_-]{8}" "$WORK/run.log"; then
    echo "FAILED: a pairing code or kit appears in the xcodebuild output" >&2; exit 1
  fi
  [[ $status == 0 ]] || { echo "FAILED: xcodebuild exited with $status" >&2; exit 1; }
  for t in ${must[@]+"${must[@]}"}; do
    grep -q "Test Case '-\[$t\]' passed" "$WORK/run.log" || { echo "FAILED: $t did not pass" >&2; exit 1; }
  done
}

# Built once before any pairing code exists: the codes are valid for 10 minutes.
echo "== building the app and its tests"
xcodebuild build-for-testing -project ios/Riegel.xcodeproj -scheme Riegel -destination "id=$DEVICE" \
  -derivedDataPath ios/build -quiet > "$WORK/build.log" 2>&1 || { tail -30 "$WORK/build.log" >&2; exit 1; }

echo "== iPhone: bridge tests, interop phase 1 (pair, read, edit, sync)"
pair interop
TEST_RUNNER_RIEGEL_INTEROP_PHASE=1 TEST_RUNNER_RIEGEL_OFFER_FILE="$WORK/offer-interop.txt" \
  TEST_RUNNER_RIEGEL_CODE_FILE="$WORK/code-interop.txt" \
  TEST_RUNNER_RIEGEL_PHONE_DIR="$WORK/phone" xctest -only-testing:RiegelTests \
  --must-pass "RiegelTests.InteropTests testPhase1PairReadEditSync" \
  --must-pass "RiegelTests.BridgeTests testHTTPSVerifiesCertificates" \
  --must-pass "RiegelTests.SetupTests testAfterAnUnlockTheSheetOpensOnlyOnceAndOnlyWhileAutoFillIsOff"
pairs_done

echo "== Mac: sees the iPhone's changes"
mac sync >/dev/null
LIST="$(mac list)"
check "$LIST" "Added on iPhone"
check "$LIST" "edited-on-iphone"
echo "ok"

echo "== Mac: removes the iPhone; iPhone: interop phase 2 (sync refused, nothing uploaded)"
mac sync remove-device "Interop iPhone" --yes >/dev/null
BEFORE="$(etag "$PERSONAL_ID")"
TEST_RUNNER_RIEGEL_INTEROP_PHASE=2 TEST_RUNNER_RIEGEL_PHONE_DIR="$WORK/phone" \
  xctest -only-testing:RiegelTests/InteropTests \
  --must-pass "RiegelTests.InteropTests testPhase2RemovedOnMacStopsSync"
AFTER="$(etag "$PERSONAL_ID")"
[[ -n "$BEFORE" && "$BEFORE" == "$AFTER" ]] || { echo "FAILED: remote copy changed ($BEFORE -> $AFTER)" >&2; exit 1; }
mac sync >/dev/null
check_not "$(mac list)" "After removal"
echo "ok: remote object unchanged by the phone ($AFTER)"

echo "== UI walkthrough"
mac vault add Empty >/dev/null
mac vault use Empty >/dev/null
mac init >/dev/null
mac sync init --endpoint "$S3" --region us-east-1 --bucket "$BUCKET" --prefix "$PREFIX" --access-key-id rustfsadmin >/dev/null 2>&1
VAULT_IDS+=("$(vault_id)")
pair empty
mac vault use Personal >/dev/null
pair personal
mkdir -p "$SHOTS"
TEST_RUNNER_RIEGEL_UI_PHASE=1 TEST_RUNNER_RIEGEL_UI_OFFER_FILE="$WORK/offer-personal.txt" \
  TEST_RUNNER_RIEGEL_UI_CODE_FILE="$WORK/code-personal.txt" \
  TEST_RUNNER_RIEGEL_UI_OFFER_EMPTY_FILE="$WORK/offer-empty.txt" \
  TEST_RUNNER_RIEGEL_UI_CODE_EMPTY_FILE="$WORK/code-empty.txt" TEST_RUNNER_SCREENSHOT_DIR="$SHOTS" \
  xctest -only-testing:RiegelUITests --must-pass "RiegelUITests.WalkthroughUITests testPhase1Walkthrough"
pairs_done
mac sync >/dev/null
# The phone deleted Bank and restored it from Recently Deleted; it restored
# GitHub's first edit from the history.
check "$(mac list)" "Bank"
check_not "$(mac deleted)" "Bank"
check "$(mac list)" "edited-in-ui"
check_not "$(mac list)" "edited-twice"
mac sync remove-device "UI iPhone" --yes >/dev/null
TEST_RUNNER_RIEGEL_UI_PHASE=2 TEST_RUNNER_SCREENSHOT_DIR="$SHOTS" xctest -only-testing:RiegelUITests \
  --must-pass "RiegelUITests.WalkthroughUITests testPhase2RemovedOnMac"
echo "== all passed; screenshots in $SHOTS"
