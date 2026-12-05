#!/usr/bin/env bash
# Usage: scripts/dist.sh <version> [outdir]
# Writes interstellard_<version>_linux_{amd64,arm64}.tar.gz and SHA256SUMS to outdir (default dist).
set -euo pipefail

version=${1:?usage: dist.sh <version> [outdir]}
version=${version#v}
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mkdir -p "${2:-$root/dist}" && cd "${2:-$root/dist}" && pwd)

# Keep in sync with WORMHOLES in the Makefile and the Dockerfile.
wormholes="echo local-exec ssh sysinfo uname mcp-stdio"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cd "$root"
for arch in amd64 arm64; do
  dir="$stage/$arch"
  mkdir -p "$dir/wormholes"
  export CGO_ENABLED=0 GOOS=linux GOARCH=$arch
  go build -trimpath -ldflags "-X main.version=$version" -o "$dir/interstellard" ./cmd/interstellard
  for w in $wormholes; do
    go build -trimpath -o "$dir/wormholes/$w" "./wormholes/$w"
  done
  cp LICENSE README.md "$dir/"
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2000-01-01 UTC' \
    -C "$dir" -czf "$out/interstellard_${version}_linux_${arch}.tar.gz" \
    interstellard wormholes LICENSE README.md
done

(cd "$out" && sha256sum interstellard_"${version}"_linux_*.tar.gz > SHA256SUMS)
