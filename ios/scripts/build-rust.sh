#!/bin/bash
# Builds riegel-ffi for the iPhone and the simulator, generates the Swift
# bindings and the xcframework into ios/Generated (git-ignored).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
export IPHONEOS_DEPLOYMENT_TARGET=17.0
PROFILE="${PROFILE:-release}"
if [[ "$PROFILE" != release && "$PROFILE" != debug ]]; then
  echo 'PROFILE must be release or debug' >&2
  exit 1
fi
FLAGS=()
if [[ "$PROFILE" == release ]]; then FLAGS+=(--release); fi
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
OUT="$ROOT/ios/Generated"
mkdir -p "$OUT/Headers"
# The host library carries the UniFFI metadata; the generator is the locked version.
cargo build --locked -p riegel-ffi --lib
cargo run --locked -p riegel-ffi --features bindgen --bin riegel-bindgen -- \
  generate --library "$TARGET_DIR/debug/libriegel_ffi.dylib" \
  --language swift --metadata-no-deps --out-dir "$OUT" --no-format
cp "$OUT/RiegelCoreFFI.h" "$OUT/Headers/"
cp "$OUT/RiegelCoreFFI.modulemap" "$OUT/Headers/module.modulemap"
for TARGET in aarch64-apple-ios aarch64-apple-ios-sim; do
  cargo build --locked -p riegel-ffi --lib --target "$TARGET" ${FLAGS[@]+"${FLAGS[@]}"}
done
rm -rf "$OUT/RiegelCore.xcframework"
xcodebuild -create-xcframework \
  -library "$TARGET_DIR/aarch64-apple-ios/$PROFILE/libriegel_ffi.a" -headers "$OUT/Headers" \
  -library "$TARGET_DIR/aarch64-apple-ios-sim/$PROFILE/libriegel_ffi.a" -headers "$OUT/Headers" \
  -output "$OUT/RiegelCore.xcframework"
