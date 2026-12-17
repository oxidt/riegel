#!/bin/bash
# The whole gate in one command: scripts/check.sh [--ios]
#
# rustfmt, clippy, the workspace tests (with the S3 tests when RustFS answers
# on localhost:9000), passkeys checked by an independent WebAuthn verifier
# (scripts/webauthn), the extension typecheck, build and tests (passkeys end
# to end through the debug host, extension/test), the Mac AutoFill extension
# (unsigned build and its tests, macOS only); with --ios also the
# iOS Rust build and the simulator tests (ios/scripts/test-sim.sh, simulator
# only). Every step runs; the exit code is non-zero if any failed.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

IOS=0
for arg in "$@"; do
  case "$arg" in
  --ios) IOS=1 ;;
  *) echo "usage: scripts/check.sh [--ios]" >&2; exit 2 ;;
  esac
done

# Tests never see the real vault or registry.
SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT
export RIEGEL_CONFIG_DIR="$SANDBOX" RIEGEL_DEV_NO_HARDWARE=1
unset RIEGEL_VAULT RIEGEL_PASSWORD

S3="${RIEGEL_TEST_S3_ENDPOINT:-http://localhost:9000}"
if curl -s -o /dev/null -m 3 "$S3/"; then
  export RIEGEL_TEST_S3_ENDPOINT="$S3"
  S3_NOTE="S3 tests ran against $S3"
elif [[ -n "${RIEGEL_TEST_S3_ENDPOINT:-}" ]]; then
  echo "Required S3 test endpoint is unavailable: $S3" >&2
  exit 1
else
  unset RIEGEL_TEST_S3_ENDPOINT
  S3_NOTE="S3 tests SKIPPED: nothing answers at $S3 (start RustFS to run them)"
fi

RESULTS=()
FAILED=0
step() {
  local name=$1
  shift
  echo "== $name"
  if "$@"; then
    RESULTS+=("ok    $name")
  else
    RESULTS+=("FAIL  $name")
    FAILED=1
  fi
}

step "cargo fmt --check" cargo fmt --all --check
step "clippy" cargo clippy --locked --workspace --all-targets -q -- -D warnings
step "cargo test" cargo test --locked --workspace -q
step "passkeys (independent verifier)" bash -c "cargo run -q --locked -p riegel-core --example webauthn_fixture >'$SANDBOX/webauthn.json' \
  && cd scripts/webauthn && bun install --frozen-lockfile >/dev/null && RIEGEL_WEBAUTHN_FIXTURE='$SANDBOX/webauthn.json' bun test"
step "extension typecheck" bash -c 'cd extension && bun install --frozen-lockfile >/dev/null && bun run check'
step "extension build" bash -c 'cd extension && bun run build'
step "extension tests (passkeys end to end with the debug host)" bash -c 'cargo build -q --locked -p riegel \
  && TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | sed -n "s/.*\"target_directory\":\"\([^\"]*\)\".*/\1/p")" \
  && cd extension && RIEGEL_BIN="$TARGET_DIR/debug/riegel" bun test'
if [[ "$(uname)" == Darwin ]]; then
  step "mac autofill extension (unsigned build + tests)" macos/build-autofill.sh --test
else
  RESULTS+=("SKIPPED  mac autofill extension (needs macOS with Xcode)")
fi
if [[ $IOS == 1 ]]; then
  step "ios rust build" ios/scripts/build-rust.sh
  if [[ -n "${RIEGEL_TEST_S3_ENDPOINT:-}" ]]; then
    step "ios simulator tests" ios/scripts/test-sim.sh
  else
    RESULTS+=("FAIL  ios simulator tests (need RustFS at $S3)")
    FAILED=1
  fi
fi

echo
echo "== summary"
printf '%s\n' "${RESULTS[@]}"
echo "$S3_NOTE"
[[ $FAILED == 0 ]] && echo "all passed" || echo "FAILED"
exit $FAILED
