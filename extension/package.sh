#!/usr/bin/env bash
# Produce a load-unpacked archive and a separate Chrome Web Store upload.
set -euo pipefail
cd "$(dirname "$0")"
out="$PWD/../dist/extension"
version=$(plutil -extract CFBundleShortVersionString raw ../macos/Info.plist)
build=$(plutil -extract CFBundleVersion raw ../macos/Info.plist)
mkdir -p "$out"
bun install --frozen-lockfile
bun run check
bun run build
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R dist/. "$work/"
for flavor in unpacked webstore; do
    # The store assigns its own ID. Only the local ZIP pins the development ID.
    bun -e '
      const path = process.argv[1];
      const manifest = await Bun.file(path).json();
      manifest.version = process.argv[2];
      if (!/^[0-9]+(\.[0-9]+){3}$/.test(manifest.version) ||
          manifest.version.split(".").some(n => +n > 65535 || String(+n) !== n))
        throw Error("Invalid extension version");
      if (process.argv[3] === "webstore") delete manifest.key;
      await Bun.write(path, JSON.stringify(manifest, null, 2) + "\n");
    ' "$work/manifest.json" "$version.$build" "$flavor"
    name="Riegel-$flavor-$version.$build.zip"
    (cd "$work" && zip -q -X -r "$name" manifest.json *.html *.js icons/*.png)
    mv "$work/$name" "$out/$name"
    unzip -tq "$out/$name"
done
