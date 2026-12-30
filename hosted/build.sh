#!/bin/sh
set -eu
cd "$(dirname "$0")"
# Use the reviewed compiler and dependency lock for every platform.
toolchain=$(awk '$1 == "toolchain" {print $2}' go.mod)
export GOWORK=off GOTOOLCHAIN=local
[ -n "$toolchain" ] && [ "$(go env GOVERSION)" = "$toolchain" ] || {
 echo "Install the reviewed Go release $toolchain before packaging" >&2
 exit 1
}
go mod verify
out=${1:-dist}
mkdir -p "$out"
export CGO_ENABLED=0
go test -mod=readonly ./...
for os in darwin linux windows; do
 for arch in arm64 amd64; do
  name=furcate-hosted-$os-$arch
  if [ "$os" = windows ]; then name=$name.exe; fi
  GOOS=$os GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o "$out/$name" .
 done
done
(cd "$out" && shasum -a 256 furcate-hosted-* >SHA256SUMS)
