#!/usr/bin/env bash
# Needs `bun install` once. Compiles the oxidt-ui theme + Tailwind classes used in src/ into
# assets/app.css (committed, so plain `cargo build` needs no Node/bun).
set -euo pipefail
cd "$(dirname "$0")"
manifest=$(cargo metadata --format-version 1 -q | python3 -c \
  "import json,sys; print(next(p['manifest_path'] for p in json.load(sys.stdin)['packages'] if p['name']=='oxidt-ui'))")
echo "@import \"$(dirname "$manifest")/theme/oxidt.css\";" > oxidt-ui.css
bun x tailwindcss -i tailwind.css -o assets/app.css --minify
