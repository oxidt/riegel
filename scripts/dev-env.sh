# Sandbox for the debug CLI and desktop app (bash/zsh): `source scripts/dev-env.sh`
# Same as dev-env.fish; undo with `riegel-dev-off`.

_riegel_root="$(cd "$(dirname "${BASH_SOURCE[0]:-${(%):-%x}}")/.." && pwd)"
# What was set before, restored by `riegel-dev-off` (as `export NAME=value`
# lines; a variable that was not set is not listed).
_riegel_saved="$(for _v in RIEGEL_CONFIG_DIR RIEGEL_VAULT RIEGEL_DEV_NO_HARDWARE; do
  if [ -n "$(eval "echo \${$_v+set}")" ]; then printf 'export %s=%q\n' "$_v" "$(eval "printf %s \"\$$_v\"")"; fi
done)"
unset _v
export RIEGEL_CONFIG_DIR="$(mktemp -d -t riegel-dev)"
_riegel_sandbox="$RIEGEL_CONFIG_DIR"
# Read by debug builds only; release builds don't know it.
export RIEGEL_DEV_NO_HARDWARE=1
unset RIEGEL_VAULT

riegel-dev() { cargo run -q --manifest-path "$_riegel_root/Cargo.toml" -p riegel -- "$@"; }

riegel-dev-off() {
  # Only the directory made above, whatever RIEGEL_CONFIG_DIR says now.
  echo "removing sandbox $_riegel_sandbox"
  rm -rf "$_riegel_sandbox"
  unset RIEGEL_CONFIG_DIR RIEGEL_VAULT RIEGEL_DEV_NO_HARDWARE _riegel_root _riegel_sandbox
  eval "$_riegel_saved"
  unset _riegel_saved
  unset -f riegel-dev riegel-dev-off
}

echo "riegel sandbox:"
echo "  RIEGEL_CONFIG_DIR=$RIEGEL_CONFIG_DIR   (vaults and registry; also used by a release binary run from here)"
echo "  RIEGEL_DEV_NO_HARDWARE=1               (debug builds: no Touch ID, no YubiKey)"
echo "  riegel-dev init, riegel-dev add …, riegel-dev (desktop app)"
echo "  local RustFS: riegel-dev sync init --endpoint http://localhost:9000 --region us-east-1 \\"
echo "      --bucket riegel --prefix dev/ --access-key-id rustfsadmin   (the local stack's own test key)"
echo "  undo: riegel-dev-off"
