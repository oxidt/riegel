#!/bin/bash
# Screenshots of the desktop app's states, for review: scripts/desktop-shots.sh [scenario…]
#
# Runs the debug app against throwaway vaults in a private temp dir and the
# local RustFS (http://localhost:9000, bucket `riegel`), with Touch ID and
# YubiKeys off (RIEGEL_DEV_NO_HARDWARE). Never the real vault, registry or
# Keychain.
#
# The app drives itself from a script (RIEGEL_DEV_SCRIPT, see
# crates/riegel-desktop/src/dev.rs) and dumps its page; headless Chrome
# renders each dump with the app's CSS at the window size. These are renders
# of the app's DOM, not window captures (screen capture needs an unlocked
# screen and the Screen Recording permission). Output: docs/screenshots/desktop.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# It would override RIEGEL_CONFIG_DIR and point the app at another vault.
unset RIEGEL_VAULT

S3="${RIEGEL_TEST_S3_ENDPOINT:-http://localhost:9000}"
BUCKET=riegel
SHOTS="$ROOT/docs/screenshots/desktop"
CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
PW=rustfsadmin   # test vault password, also the RustFS secret and a valid OTP key

umask 077
WORK="$(mktemp -d)"
PREFIX="riegel-desktop-shots-$(uuidgen | tr 'A-Z' 'a-z')/"
# Processes started here, as "PID PATTERN": PATTERN is part of their command
# line, checked before signalling so a reused PID is never hit.
TRACKED=()
OBJECTS=()

printf 'user = "rustfsadmin:rustfsadmin"\n' > "$WORK/curl.cfg"
printf '%s' "$PW" > "$WORK/pw"
s3curl() { curl -sS -K "$WORK/curl.cfg" --aws-sigv4 "aws:amz:us-east-1:s3" "$@"; }

track() { TRACKED+=("$1 $2"); }
untrack() {
  local keep=() e
  for e in ${TRACKED[@]+"${TRACKED[@]}"}; do [[ ${e%% *} == "$1" ]] || keep+=("$e"); done
  TRACKED=(${keep[@]+"${keep[@]}"})
}
# stop PID: SIGTERM, only if PID still is the process started here.
stop() {
  local e cmd
  for e in ${TRACKED[@]+"${TRACKED[@]}"}; do
    [[ ${e%% *} == "$1" ]] || continue
    cmd=$(ps -p "$1" -o command= 2>/dev/null || true)
    if [[ -n $cmd && $cmd == *"${e#* }"* ]]; then kill "$1" 2>/dev/null || true; fi
  done
  untrack "$1"
}

cleanup() {
  local e
  for e in ${TRACKED[@]+"${TRACKED[@]}"}; do stop "${e%% *}"; done
  for o in ${OBJECTS[@]+"${OBJECTS[@]}"}; do s3curl -X DELETE -o /dev/null "$S3/$BUCKET/$o" || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

cargo build -q -p riegel
cargo build -q -p riegel-platform --example qr_dump_text
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
RIEGEL="$TARGET_DIR/debug/riegel"
QR_TEXT="$TARGET_DIR/debug/examples/qr_dump_text"
mkdir -p "$SHOTS"

# A device: its own config dir. `use_device NAME` selects it for `cli` and `app`.
use_device() { CFG="$WORK/$1"; mkdir -p "$CFG"; }
cli() { RIEGEL_CONFIG_DIR="$CFG" RIEGEL_DEV_NO_HARDWARE=1 RIEGEL_PASSWORD="$PW" "$RIEGEL" "$@"; }
vault_id() { cli sync status | sed -n 's/^vault id: *//p'; }
# sync init against ENDPOINT (default: RustFS); remembers the object for cleanup.
sync_init() {
  cli sync init --endpoint "${1:-$S3}" --region us-east-1 --bucket "$BUCKET" --prefix "$PREFIX" \
    --access-key-id rustfsadmin >/dev/null 2>&1
  OBJECTS+=("$PREFIX$(vault_id).json")
}

# A vault with a few entries, one with a one-time code.
sample_vault() {
  cli init >/dev/null
  cli add GitHub --url https://github.com -u octocat --otp --generate >/dev/null 2>&1
  cli add "Mail" --url https://mail.example.com -u me@example.com --generate >/dev/null 2>&1
  cli add "Bank" --url https://bank.example -u 4711 --generate >/dev/null 2>&1
}

# server MODE [PORT]: a local stand-in on PORT (default: a free one). Prints
# "PID PORT"; the caller tracks PID (`track PID "- MODE"`: the interpreter may
# show up under another name than python3, its arguments do not). Modes:
#   forward    TCP forwarder to RustFS: kill it to go "offline"
#   blackhole  accepts and never answers: requests hang until their timeout
#   yes        an "S3" that accepts every PUT, also conditional ones
server() {
  local out; out=$(mktemp "$WORK/server.XXXXXX")
  python3 - "$1" "${2:-0}" "$S3" > "$out" 2>/dev/null <<'EOF' &
import socket, sys, threading, urllib.parse
mode, port, upstream = sys.argv[1], int(sys.argv[2]), urllib.parse.urlparse(sys.argv[3])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen()
print(srv.getsockname()[1], flush=True)
def pipe(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
def yes(c):
    f = c.makefile("rb")
    f.readline()
    length = 0
    while (line := f.readline().strip()):
        if line.lower().startswith(b"content-length:"): length = int(line.split(b":")[1])
    f.read(length)
    c.sendall(b'HTTP/1.1 200 OK\r\nETag: "1"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    c.close()
held = []
while True:
    c, _ = srv.accept()
    if mode == "forward":
        u = socket.create_connection((upstream.hostname, upstream.port or 80))
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    elif mode == "yes":
        threading.Thread(target=yes, args=(c,), daemon=True).start()
    else:
        held.append(c)
EOF
  local pid=$!
  for _ in $(seq 100); do
    [[ -s "$out" ]] && break
    kill -0 "$pid" 2>/dev/null || { echo "FAILED: the $1 server did not start" >&2; exit 1; }
    sleep 0.1
  done
  [[ -s "$out" ]] || { kill "$pid" 2>/dev/null; echo "FAILED: the $1 server did not start within 10 s" >&2; exit 1; }
  echo "$pid $(cat "$out")"
}

# app NAME WxH [unlock]: runs the desktop app on the current device with the
# script on stdin, then renders its dumps. Dumps named `private-*` are not
# rendered (they may show a secret). With `unlock`, the app unlocks at
# launch with the test password.
app() {
  local name=$1 size=$2 unlock=${3:-}
  local out="$WORK/out-$name"
  mkdir -p "$out"
  cat > "$WORK/$name.script"
  echo "quit" >> "$WORK/$name.script"
  local env=(RIEGEL_CONFIG_DIR="$CFG" RIEGEL_DEV_NO_HARDWARE=1 RIEGEL_DEV_WINDOW="$size"
    RIEGEL_DEV_SCRIPT="$WORK/$name.script" RIEGEL_DEV_OUT="$out")
  [[ $unlock == unlock ]] && env+=(RIEGEL_DEV_PASSWORD_FILE="$WORK/pw")
  env "${env[@]}" "$RIEGEL" > "$out/app.log" 2>&1 &
  local pid=$!
  track "$pid" "$RIEGEL"
  APP_PID=$pid
  APP_OUT=$out
  if [[ ${APP_BACKGROUND:-0} == 1 ]]; then return; fi
  app_wait
}

# Waits for the app started last, then renders its dumps.
app_wait() {
  local pid=$APP_PID out=$APP_OUT
  for _ in $(seq 240); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  if kill -0 "$pid" 2>/dev/null; then stop "$pid"; echo "FAILED: the app did not finish" >&2; exit 1; fi
  local status=0
  wait "$pid" || status=$?
  untrack "$pid"
  if [[ $status != 0 ]]; then
    echo "FAILED: the app exited with status $status" >&2
    sed 's/^/  app: /' "$out/app.log" >&2
    exit 1
  fi
  if [[ -f "$out/error.txt" ]]; then
    echo "FAILED: $(cat "$out/error.txt")" >&2
    sed 's/^/  app: /' "$out/app.log" >&2
    exit 1
  fi
  for dump in "$out"/*.html; do
    [[ -e $dump ]] || continue
    local base; base=$(basename "$dump" .html)
    [[ $base == private-* ]] && continue
    render "$dump" "$SHOTS/$base.png"
  done
}

# render DUMP PNG: at the window size the dump was taken at.
render() {
  local size; size=$(sed -n 's/.*<!--riegel-window \([0-9]*x[0-9]*\)-->.*/\1/p' "$1" | head -1)
  "$CHROME" --headless=new --disable-gpu --no-first-run --user-data-dir="$WORK/chrome" --hide-scrollbars \
    --force-device-scale-factor=2 --window-size="${size/x/,}" --screenshot="$2" "file://$1" >/dev/null 2>&1
  echo "  $(basename "$2") ($size)"
}

go() { touch "$APP_OUT/$1.go"; }

# ---- scenarios ---------------------------------------------------------------

scenario_existing() {
  echo "== existing UI: unlock, list, detail, editor, switcher"
  use_device existing
  sample_vault
  cli vault add Work >/dev/null
  app existing-unlock 920x620 <<EOF
wait Locked
dump 01-unlock
fill Master password = wrong
click Unlock
wait wrong master password
dump 01-unlock-wrong
EOF
  app existing-vault 920x620 unlock <<EOF
wait GitHub
dump 02-list
click GitHub
wait One-time code
dump 03-detail-otp
click More for this entry
wait History…
dump 03-entry-menu
key Escape
gone History…
click Edit
wait Delete entry
dump 04-editor
click Cancel
click Switch vault
wait New vault
dump 05-switcher
EOF
}

# Connect a device: the offer (QR), the request with the code typed in,
# connected; then the device list, a removal confirmation, the removed
# state on the other device, the recovery kit form and the repair
# confirmation. The other device is the CLI (`riegel sync join`).
scenario_connect() {
  echo "== connect a device, devices, removal, recovery kit, repair"
  use_device connect-mac
  sample_vault
  sync_init
  local mac="$CFG" id; id=$(vault_id)
  APP_BACKGROUND=1 app connect 920x620 unlock <<EOF
wait GitHub
click More
click Connect a device…
wait waiting for the device
dump 30-connect-offer
dump private-offer
wait wants to join
dump 31-connect-request
fill connect-code = <file:$WORK/code>
click Approve
wait is connected
dump 32-connect-connected
click Done
click More
click Sync settings and devices…
wait Devices
dump 33-devices
click Remove…
wait Keep access
dump 34-remove-confirm
modal
key Escape
gone Keep access
wait Devices
modal
click Recovery kit…
wait Create recovery kit
dump 36-recovery-kit-form
EOF
  while [[ ! -f "$APP_OUT/private-offer.html" ]]; do
    kill -0 "$APP_PID" 2>/dev/null || { app_wait; exit 1; }
    sleep 0.2
  done
  "$QR_TEXT" "$APP_OUT/private-offer.html" "$WORK/offer.txt" >/dev/null
  use_device connect-laptop
  cli sync join --name Laptop < "$WORK/offer.txt" > /dev/null 2> "$WORK/join.log" &
  local join=$!
  track "$join" "$RIEGEL"
  for _ in $(seq 100); do
    sed -n 's/.*type this code: \([0-9]\{3\}\) \([0-9]\{3\}\).*/\1\2/p' "$WORK/join.log" > "$WORK/code"
    [[ -s "$WORK/code" ]] && break
    sleep 0.2
  done
  [[ -s "$WORK/code" ]] || { echo "FAILED: no code from sync join" >&2; exit 1; }
  local status=0
  wait "$join" || status=$?
  untrack "$join"
  [[ $status == 0 ]] || { echo "FAILED: sync join exited with $status" >&2; exit 1; }
  app_wait
  local laptop="$CFG"

  # The Mac removes the laptop; the laptop's app shows the removed state.
  CFG="$mac"
  cli sync remove-device Laptop --yes >/dev/null 2>&1
  CFG="$laptop"
  app removed 920x620 unlock <<EOF
wait Turn sync off here
dump 35-removed
EOF

  # A damaged copy on the Mac: the repair confirmation.
  CFG="$mac"
  printf 'garbage' > "$WORK/garbage"
  s3curl -X PUT --data-binary @"$WORK/garbage" -o /dev/null "$S3/$BUCKET/$PREFIX$id.json"
  app repair 920x620 unlock <<EOF
wait Repair…
click Repair…
wait get the new key
dump 37-repair-confirm
EOF
}

# Sync set up through a forwarder that is then stopped: "offline".
# Sets OFFLINE_PORT.
offline_device() {
  read -r fwd OFFLINE_PORT < <(server forward)
  track "$fwd" "- forward"
  sync_init "http://localhost:$OFFLINE_PORT"
  stop "$fwd"
}

scenario_setup() {
  echo "== set up sync in the app"
  use_device setup
  sample_vault
  read -r bh bh_port < <(server blackhole); track "$bh" "- blackhole"
  read -r yes yes_port < <(server yes); track "$yes" "- yes"
  printf 'wrong-secret' > "$WORK/wrong"
  app setup 920x620 unlock <<EOF
wait GitHub
dump 10-sync-off
click More
click Set up sync…
wait Turn on sync
dump 11-setup-empty
fill sync-endpoint = http://s3.example.com
click Turn on sync
wait must use https
dump 12-setup-invalid
fill sync-endpoint = http://localhost:$bh_port
fill sync-bucket = $BUCKET
fill sync-key-id = rustfsadmin
fill sync-secret = <file:$WORK/pw>
click Turn on sync
wait Checking the bucket
dump 13-setup-checking
wait Can't reach the server
dump 14-setup-unreachable
fill sync-endpoint = http://localhost:$yes_port
click Turn on sync
wait support conditional writes
dump 14-setup-no-conditional-writes
fill sync-endpoint = $S3
fill sync-secret = <file:$WORK/wrong>
click Turn on sync
wait refused the access key
dump 14-setup-access-denied
fill sync-secret = <file:$WORK/pw>
fill sync-prefix = $PREFIX
click Turn on sync
wait Sync is on
dump 15-setup-done
click Connect a device
wait waiting for the device
dump 16-setup-connect-device
EOF
  OBJECTS+=("$PREFIX$(vault_id).json")
  stop "$bh"
  stop "$yes"
}

scenario_status() {
  echo "== sync status, settings, turning sync off"
  use_device status
  sample_vault
  sync_init
  app status 920x620 unlock <<EOF
wait Synced at
dump 20-status-synced
click More
wait Connect a device…
dump 20-vault-menu-synced
key Escape
gone Connect a device…
click More
click Sync settings and devices…
wait Vault ID
dump 21-settings
modal
click Turn off sync…
wait Turn off sync for
dump 22-turn-off-confirm
click Turn off sync
gone Synced at
dump 23-sync-turned-off
EOF
}

scenario_syncing() {
  echo "== a sync that hangs (server not answering)"
  use_device syncing
  sample_vault
  offline_device
  read -r bh _ < <(server blackhole "$OFFLINE_PORT"); track "$bh" "- blackhole"
  app syncing 920x620 unlock <<EOF
wait Syncing…
dump 24-status-syncing
EOF
  stop "$bh"
}

scenario_offline() {
  echo "== offline at launch"
  use_device offline
  sample_vault
  offline_device
  app offline 920x620 unlock <<EOF
wait Offline
dump 25-status-offline
click Offline
wait Sync failed
dump 26-offline-details
EOF
}

# Needs a second device paired from the CLI, i.e. pairing automation, which
# comes with the app's pairing screens (phase 2).
scenario_rotated() { echo "== skipped: rotated/removed state needs pairing automation" >&2; }

scenario_damaged() {
  echo "== damaged synced copy"
  use_device damaged
  sample_vault
  sync_init
  local id; id=$(vault_id)
  printf '{"version":2,"vault_id":"%s","data":""}' "$id" > "$WORK/damaged.json"
  s3curl -X PUT --data-binary @"$WORK/damaged.json" -o /dev/null "$S3/$BUCKET/$PREFIX$id.json"
  app damaged 920x620 unlock <<EOF
wait The synced copy is damaged
dump 28-remote-damaged
EOF
}

scenario_e2e() { echo "== skipped: end to end needs pairing automation" >&2; }

# History: two password changes, the list, an older version revealed, the
# restore confirmation; then a deletion and Recently deleted.
scenario_history() {
  echo "== history, restore, recently deleted"
  use_device history
  sample_vault
  app history 920x620 unlock <<EOF
wait GitHub
click GitHub
click Edit
fill password = second-password
click Save
wait Saved
click Edit
fill password = third-password
click Save
wait Saved
click More for this entry
click History…
wait Password changed
dump 40-history-list
click Version 2
wait Restore this version
click Show Password
dump 41-history-version-revealed
click Restore this version…
wait Its fields become the current values
dump 42-history-restore-confirm
click Restore
wait Version restored
click Version 4
wait One-time code
dump 47-history-created-masked
key Escape
click Edit
click Delete entry
click Really delete?
click More
click Recently deleted…
wait days left
dump 43-recently-deleted
EOF
}

# A sync that sets changes aside and leaves a notice: device D (recovered
# from a kit before C's change) rotates on top of a copy rolled back to
# before C's change, so the Mac, which had synced C's change, sets it aside.
scenario_setaside() {
  echo "== notice banner and set aside"
  use_device setaside-mac
  sample_vault
  sync_init
  local mac="$CFG" id; id=$(vault_id)
  cli sync recovery-kit --print > "$WORK/kit.txt" 2>/dev/null
  use_device setaside-c
  cli sync recover --name Laptop < "$WORK/kit.txt" >/dev/null 2>&1
  local c="$CFG"
  use_device setaside-d
  cli sync recover --name Tablet < "$WORK/kit.txt" >/dev/null 2>&1
  local d="$CFG"
  s3curl -o "$WORK/before.json" "$S3/$BUCKET/$PREFIX$id.json"
  CFG="$c"; cli add "Shared Wi-Fi" -u guest --generate >/dev/null 2>&1; cli sync >/dev/null 2>&1
  CFG="$mac"; cli sync >/dev/null 2>&1
  s3curl -X PUT --data-binary @"$WORK/before.json" -o /dev/null "$S3/$BUCKET/$PREFIX$id.json"
  CFG="$d"; cli sync rotate >/dev/null 2>&1
  CFG="$mac"
  app setaside 920x620 unlock <<EOF
wait not part of the synced copy
dump 44-notice-set-aside
click Show
wait kept on this Mac for 90 days
dump 45-set-aside
click Shared Wi-Fi
wait Set aside on this Mac
dump 46-set-aside-history
EOF
}

all=(existing connect setup status syncing offline damaged history setaside)
for s in "${@:-${all[@]}}"; do "scenario_$s"; done
echo "== screenshots in $SHOTS"
