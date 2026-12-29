#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:-dist}
mkdir -p "$out"
export CGO_ENABLED=0
go test ./...
for os in darwin linux windows; do
 for arch in arm64 amd64; do
  name=furcate-hosted-$os-$arch
  if [ "$os" = windows ]; then name=$name.exe; fi
  GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/$name" .
 done
done
(cd "$out" && shasum -a 256 furcate-hosted-* >SHA256SUMS)
