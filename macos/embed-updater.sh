#!/usr/bin/env bash
# The main app is signed last by bundle.sh. Only the desktop uses Sparkle.
set -euo pipefail
app=$1
identity=$2
plist="$app/Contents/Info.plist"
framework="$app/Contents/Frameworks/Sparkle.framework"
mkdir -p "$app/Contents/Frameworks"
ditto "${RIEGEL_SPARKLE:?}/Sparkle.framework" "$framework"
cp "$RIEGEL_SPARKLE/LICENSE" "$app/Contents/Resources/Sparkle-LICENSE.txt"
plutil -insert SUFeedURL -string 'https://github.com/oxidt/riegel/releases/latest/download/appcast.xml' "$plist"
plutil -insert SUPublicEDKey -string "${RIEGEL_UPDATE_PUBLIC_KEY:?}" "$plist"
plutil -insert SUVerifyUpdateBeforeExtraction -bool YES "$plist"
plutil -insert SURequireSignedFeed -bool YES "$plist"
# Let Sparkle ask for update permission on second launch.
plutil -insert SUAutomaticallyUpdate -bool YES "$plist"

# The desktop is not sandboxed. It doesn't use Sparkle's XPC services.
base="$framework/Versions/B"
rm -rf "$framework/XPCServices" "$base/XPCServices"
for component in "$base/Autoupdate" "$base/Updater.app" "$framework"; do
  codesign --force --options runtime --timestamp --sign "$identity" "$component"
done
codesign --verify --deep --strict "$framework"
