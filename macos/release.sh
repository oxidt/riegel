#!/usr/bin/env bash
# preview: local Apple Development DMG. release: Developer ID, notary and
# signed Sparkle feed. Neither mode publishes anything to GitHub or Chrome.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(plutil -extract CFBundleShortVersionString raw macos/Info.plist)
build=$(plutil -extract CFBundleVersion raw macos/Info.plist)
tag="v$version-$build"
name="Riegel-$version-$build-arm64"
case "${1:-}" in
  preview)
    unset RIEGEL_STORE_ID
    name="$name-preview"
    out="$PWD/dist/preview/$tag"
    ;;
  release)
    if ! security find-identity -v -p codesigning | grep 'Developer ID Application: .* (BGST57SQUV)' >/dev/null; then
      echo 'Missing Developer ID Application certificate for team BGST57SQUV.' >&2
      exit 1
    fi
    : "${RIEGEL_NOTARY_PROFILE:?Set the notarytool Keychain profile name}"
    if [[ ! ${RIEGEL_STORE_ID:-} =~ ^[a-p]{32}$ ]]; then
      echo 'Set RIEGEL_STORE_ID to the Chrome Web Store item ID.' >&2
      exit 1
    fi
    out="$PWD/dist/releases/$tag"
    if [[ -e "$out" ]]; then echo "Already built $tag. Increment CFBundleVersion." >&2; exit 1; fi
    RIEGEL_SPARKLE=$(macos/sparkle.sh)
    RIEGEL_UPDATE_PUBLIC_KEY=$("$RIEGEL_SPARKLE/bin/generate_keys" --account com.oxidt.riegel -p)
    export RIEGEL_SPARKLE RIEGEL_UPDATE_PUBLIC_KEY
    ;;
  *) echo 'Usage: macos/release.sh preview|release' >&2; exit 2 ;;
esac
[[ $(uname -m) == arm64 ]] || { echo 'Build on Apple silicon.' >&2; exit 1; }
extension/package.sh
work=$(mktemp -d "$PWD/dist/.release.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/image" "$work/files"
export APP="$work/image/Riegel.app"
if [[ $1 == release ]]; then
  macos/bundle.sh --distribution
else
  macos/bundle.sh
fi
test -d "$APP/Contents/PlugIns/RiegelAutoFill.appex"
codesign --verify --deep --strict "$APP"
lipo -verify_arch arm64 "$APP/Contents/MacOS/riegel"
ln -s /Applications "$work/image/Applications"
dmg="$work/files/$name.dmg"
hdiutil create -quiet -volname Riegel -srcfolder "$work/image" -format UDZO -fs HFS+ "$dmg"
hdiutil verify -quiet "$dmg"

if [[ $1 == release ]]; then
  codesign --verify --strict -R='anchor apple generic and certificate leaf[subject.OU] = "BGST57SQUV" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' "$APP"
  codesign --timestamp --sign 'Developer ID Application' "$dmg"
  xcrun notarytool submit "$dmg" --keychain-profile "$RIEGEL_NOTARY_PROFILE" --wait
  xcrun stapler staple "$dmg"
  xcrun stapler validate "$dmg"
  spctl --assess --type open --context context:primary-signature "$dmg"
  "$RIEGEL_SPARKLE/bin/generate_appcast" --account com.oxidt.riegel \
    --download-url-prefix "https://github.com/oxidt/riegel/releases/download/$tag/" "$work/files"
  "$RIEGEL_SPARKLE/bin/sign_update" --account com.oxidt.riegel --verify "$work/files/appcast.xml"
  grep -q "sparkle:edSignature=" "$work/files/appcast.xml"
else
  cp "dist/extension/Riegel-unpacked-$version.$build.zip" "$work/files/"
fi
(cd "$work/files" && shasum -a 256 ./* > SHA256SUMS)
mkdir -p "$out"
mv "$work/files/"* "$out/"
echo "$out"
