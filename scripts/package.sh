#!/usr/bin/env bash
# Packages one built binary for release: dist/cipherproof-<version>-<target>.(tar.gz|zip)
# with the licenses and README alongside it.
#
# Usage: scripts/package.sh <target> <path-to-binary>
set -euo pipefail

target=$1
binary=$2
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
name="cipherproof-v$version-$target"

rm -rf "dist/$name"
mkdir -p "dist/$name"
cp "$binary" LICENSE-MIT LICENSE-APACHE README.md "dist/$name/"

cd dist
if [[ $target == *windows* ]]; then
  7z a -bd -tzip "$name.zip" "$name" >/dev/null
else
  # Fixed owner, mode and mtime so the archive itself is reproducible too.
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' \
    -czf "$name.tar.gz" "$name" 2>/dev/null ||
    tar -czf "$name.tar.gz" "$name" # BSD tar on macOS lacks the GNU flags
fi
rm -rf "$name"
ls -l "$name".*
