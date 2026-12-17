#!/usr/bin/env bash
# Fetch the pinned release including the appcast tools. Print the extracted path.
set -euo pipefail
cd "$(dirname "$0")"
version=2.10.1
digest=1a856d2a9edb8e628de88121d7be04cf0e2167f8641650b78fca00b14244cf27
mkdir -p "build/sparkle-$version"
cd "build/sparkle-$version"
if [[ ! -f Sparkle.tar.xz ]]; then
  curl -fsSL --retry 2 -o Sparkle.tar.xz.tmp \
    "https://github.com/sparkle-project/Sparkle/releases/download/$version/Sparkle-$version.tar.xz"
  mv Sparkle.tar.xz.tmp Sparkle.tar.xz
fi
echo "$digest  Sparkle.tar.xz" | shasum -a 256 -c - >&2
tar -xf Sparkle.tar.xz Sparkle.framework bin LICENSE
pwd
