# Sandbox for the debug CLI and desktop app: `source scripts/dev-env.fish`
#
# Points this shell at a throwaway config dir (vaults and registry), turns
# Touch ID and YubiKeys off for debug builds, and adds `riegel-dev` (the debug
# build: no arguments opens the desktop app). Nothing here touches the real
# vault in ~/Library/Application Support/riegel. Undo with `riegel-dev-off`.

set -l root (path resolve (status dirname)/..)
# What was set before, restored by `riegel-dev-off` (a list per variable:
# empty = it was not set).
set -g __riegel_saved
for v in RIEGEL_CONFIG_DIR RIEGEL_VAULT RIEGEL_DEV_NO_HARDWARE
    if set -q $v
        set -g __riegel_saved_$v $$v
        set -a __riegel_saved $v
    end
end
set -gx RIEGEL_CONFIG_DIR (mktemp -d -t riegel-dev)
set -g __riegel_sandbox $RIEGEL_CONFIG_DIR
# Read by debug builds only; release builds don't know it.
set -gx RIEGEL_DEV_NO_HARDWARE 1
set -e RIEGEL_VAULT

function riegel-dev --inherit-variable root --description 'debug riegel against the sandbox'
    cargo run -q --manifest-path $root/Cargo.toml -p riegel -- $argv
end

function riegel-dev-off --description 'leave the riegel sandbox'
    # Only the directory made above, whatever RIEGEL_CONFIG_DIR says now.
    echo "removing sandbox $__riegel_sandbox"
    rm -rf $__riegel_sandbox
    set -e RIEGEL_CONFIG_DIR RIEGEL_VAULT RIEGEL_DEV_NO_HARDWARE __riegel_sandbox
    for v in $__riegel_saved
        set -l saved __riegel_saved_$v
        set -gx $v $$saved
        set -e $saved
    end
    set -e __riegel_saved
    functions -e riegel-dev riegel-dev-off
end

echo "riegel sandbox:"
echo "  RIEGEL_CONFIG_DIR=$RIEGEL_CONFIG_DIR   (vaults and registry; also used by a release binary run from here)"
echo "  RIEGEL_DEV_NO_HARDWARE=1               (debug builds: no Touch ID, no YubiKey)"
echo "  riegel-dev init, riegel-dev add …, riegel-dev (desktop app)"
echo "  local RustFS: riegel-dev sync init --endpoint http://localhost:9000 --region us-east-1 \\"
echo "      --bucket riegel --prefix dev/ --access-key-id rustfsadmin   (the local stack's own test key)"
echo "  undo: riegel-dev-off"
