#!/usr/bin/env bash
# Oxidt's Linux job. Keep the same test suite as the Mac, with a required,
# disposable S3 endpoint and no Apple signing credentials.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

cd "$work"
arch=$(uname -m)
case "$arch" in
  aarch64)
    bun_arch=aarch64
    bun_sha=ed01000f85bd97785228ad2845dc92a1860b8054856826d7317690ac8f8ee74b
    rustfs_sha=5c2d4dad2685f41635441b685dc4dead225f84bce2a9a365d87f8151ec88a049
    ;;
  x86_64)
    bun_arch=x64-baseline
    bun_sha=6bddacd6a65855698b9816f2d74871eda4dd0b7fa921140c6445248f94a742fd
    rustfs_sha=4a25e48f5b5ae610a679b5324206962c6fb0eb20a9fa7ab6cb20e178cf6c534b
    ;;
  *) echo "Unsupported runner architecture $arch" >&2; exit 1 ;;
esac
curl -fsSL --retry 3 -o bun.zip "https://github.com/oven-sh/bun/releases/download/bun-v1.3.5/bun-linux-$bun_arch.zip"
curl -fsSL --retry 3 -o rustfs.zip "https://github.com/rustfs/rustfs/releases/download/1.0.4/rustfs-linux-$arch-gnu-v1.0.4.zip"
echo "$bun_sha  bun.zip" | sha256sum --check
echo "$rustfs_sha  rustfs.zip" | sha256sum --check
unzip -qj bun.zip '*/bun'
unzip -qj rustfs.zip rustfs
export PATH="$work:$PATH"
mkdir data
export RIEGEL_TEST_S3_ENDPOINT=http://127.0.0.1:19847
export RUSTFS_ACCESS_KEY=rustfsadmin RUSTFS_SECRET_KEY=rustfsadmin RUSTFS_CONSOLE_ENABLE=false
./rustfs server --address 127.0.0.1:19847 "$work/data" >rustfs.log 2>&1 &
pid=$!
curl -fsS --retry 15 --retry-connrefused --retry-delay 1 \
  --aws-sigv4 aws:amz:us-east-1:s3 --user "$RUSTFS_ACCESS_KEY:$RUSTFS_SECRET_KEY" \
  -X PUT "$RIEGEL_TEST_S3_ENDPOINT/riegel" || { tail rustfs.log; exit 1; }

cd - >/dev/null
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
# Reap orphaned children and honor file mode bits even in a root container.
# The CLI process-group and executable permission tests rely on both.
tini -s -- setpriv --bounding-set=-dac_override,-dac_read_search scripts/check.sh
