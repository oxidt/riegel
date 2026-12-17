#!/usr/bin/env bash
# Renders every app icon from the SVGs in assets/logo (the only source):
# iPhone app icon (light, dark, tinted), Mac app icon (.icns), Mac menu bar
# icon, browser extension icons. Needs rsvg-convert (brew install librsvg);
# iconutil is part of macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=assets/logo
png() { rsvg-convert -w "$2" -h "$2" "$SRC/$1.svg" -o "$3"; }

IOS=ios/Sources/Assets.xcassets/AppIcon.appiconset
mkdir -p "$IOS"
# App Store icons must have no alpha channel.
for v in light dark tinted; do
  png "icon-$v" 1024 "$IOS/AppIcon-$v.png"
  magick "$IOS/AppIcon-$v.png" -background black -alpha remove -alpha off -strip -define png:color-type=2 "$IOS/AppIcon-$v.png"
done

SET="$(mktemp -d)/Riegel.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  png tile-dark "$s" "$SET/icon_${s}x${s}.png"
  png tile-dark "$((s * 2))" "$SET/icon_${s}x${s}@2x.png"
done
iconutil -c icns "$SET" -o macos/Riegel.icns
rm -rf "$(dirname "$SET")"

# Mac menu bar icon: a template image, 18 pt high (36 px for Retina).
rsvg-convert -h 36 "$SRC/menubar.svg" -o crates/riegel-desktop/assets/menubar.png

EXT=extension/static/icons
mkdir -p "$EXT"
# Toolbar sizes use the bolder drawing without a margin.
for s in 16 32; do png tile-small "$s" "$EXT/icon-$s.png"; done
for s in 48 128; do png tile-dark "$s" "$EXT/icon-$s.png"; done
echo "icons written: $IOS, macos/Riegel.icns, crates/riegel-desktop/assets/menubar.png, $EXT"
