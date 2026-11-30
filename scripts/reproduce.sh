#!/usr/bin/env bash
# Rebuilds a published Linux binary from its tag on your own machine and
# compares the bytes with the release. Needs docker and curl.
#
# Usage: scripts/reproduce.sh <tag> <x86_64|aarch64>
set -euo pipefail

tag=$1
arch=$2
target="$arch-unknown-linux-musl"
repo=lcbasu/cipherproof
platform=linux/amd64; [[ $arch == aarch64 ]] && platform=linux/arm64
dir=$(mktemp -d)

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" "https://github.com/$repo" "$dir/src" 2>/dev/null
# The image that built this tag, read from the tag's own release workflow.
image=$(sed -n 's/^  IMAGE: *//p' "$dir/src/.github/workflows/release.yml")
[[ $image == rust@sha256:* ]] || { echo "no pinned IMAGE in release.yml" >&2; exit 2; }

printf '# reproduce %s %s\n# date     %s\n# machine  %s, docker %s\n# image    %s (from the tag'"'"'s release.yml)\n\n' \
  "$tag" "$target" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -sm)" \
  "$(docker version --format '{{.Server.Version}}')" "$image"

echo "\$ git clone --branch $tag https://github.com/$repo  # into an empty dir"
echo "  at $(git -C "$dir/src" rev-parse HEAD)"

echo
echo "\$ docker run --platform $platform <image> cargo build --release --locked --target $target"
docker run --rm --platform "$platform" -v "$dir/src":/my/own/path -w /my/own/path \
  -e SOURCE_DATE_EPOCH=0 "$image" \
  cargo build -q --release --locked --target "$target" 2>&1 | grep -v '^info:' | sed 's/^/  /' || true
mine=$(sha256 "$dir/src/target/$target/release/cipherproof" | cut -d' ' -f1)

echo
echo "\$ curl the published $target archive and extract it"
curl -sSfL "https://github.com/$repo/releases/download/$tag/cipherproof-$tag-$target.tar.gz" |
  tar -xz -C "$dir"
theirs=$(sha256 "$dir"/cipherproof-*/cipherproof | cut -d' ' -f1)

echo
printf '  published (GitHub Actions)  %s\n  rebuilt here                %s\n\n' "$theirs" "$mine"
if [[ $mine == "$theirs" ]]; then
  echo "reproducible: identical bytes"
else
  echo "NOT reproducible"; exit 1
fi
