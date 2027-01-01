#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SolidVNC-Commercial
#
# Build the gateway for all systems, and make one archive for each.
#
# Usage: package.sh DIRECTORY
#   DIRECTORY  The directory for the archives.
set -euo pipefail
source=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
output=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$source"

# Make the archive for one system.
# $1  The system, with the name that Go uses.
# $2  The processor, with the name that Go uses.
package() {
  local name=solidvnc-gateway-$1-$2
  local directory=$work/$name
  mkdir "$directory"
  CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags='-s -w' -o "$directory/" ./cmd/solidvnc-gateway
  cp LICENSE COPYRIGHT.md docs/installation.md "$directory"
  # The program contains the standard library of Go.
  { echo 'The program contains parts of Go, https://go.dev'; echo; cat "$(go env GOROOT)/LICENSE"; } \
    >"$directory/third-party.txt"
  [ "$1" != linux ] || cp deploy/solidvnc-gateway.service "$directory"
  if [ "$1" = windows ]; then
    (cd "$work" && zip -qr "$output/$name.zip" "$name")
  else
    tar -C "$work" --owner=0 --group=0 -czf "$output/$name.tar.gz" "$name"
  fi
}

for system in linux/amd64 linux/arm64 windows/amd64 darwin/arm64 darwin/amd64 freebsd/amd64; do
  package "${system%/*}" "${system#*/}"
done
ls -l "$output"
