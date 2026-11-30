#!/usr/bin/env bash
# Downloads one release asset into an empty directory and checks it the way a
# stranger would: Sigstore signature on the checksums, GitHub build
# provenance on the archive, the checksum itself, then runs the binary.
#
# Usage: scripts/verify-release.sh <tag> <target>
#        TAMPER=1 scripts/verify-release.sh <tag> <target>   # must be rejected
# Needs: curl, cosign, gh, shasum or sha256sum
set -euo pipefail

tag=$1
target=$2
repo=lcbasu/cipherproof
base="https://github.com/$repo/releases/download/$tag"
case $target in *windows*) ext=zip ;; *) ext=tar.gz ;; esac
asset="cipherproof-$tag-$target.$ext"
dir=$(mktemp -d)
cd "$dir"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

printf '# verify %s %s\n# date     %s\n# machine  %s\n# workdir  %s (empty)\n\n' \
  "$tag" "$target" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -sm)" "$dir"

echo "\$ curl -sSfLO $base/{$asset,SHA256SUMS,SHA256SUMS.sigstore.json}"
for f in "$asset" SHA256SUMS SHA256SUMS.sigstore.json; do curl -sSfLO "$base/$f"; done
ls -l | awk 'NR > 1 {printf "  %9s  %s\n", $5, $9}'

if [[ ${TAMPER:-} == 1 ]]; then
  echo
  echo "\$ printf x >> $asset    # tamper: append one byte"
  printf x >>"$asset"
  echo
  echo "\$ gh attestation verify $asset --repo $repo"
  if gh attestation verify "$asset" --repo "$repo" >/dev/null 2>&1; then
    echo "  ACCEPTED (this is a failure)"; exit 1
  fi
  echo "  rejected: no attestation matches this file's digest"
  echo
  echo "\$ sha256 check against the signed SHA256SUMS"
  want=$(awk -v f="$asset" '$2 == f {print $1}' SHA256SUMS)
  got=$(sha256 "$asset" | cut -d' ' -f1)
  printf '  signed  %s\n  actual  %s\n' "$want" "$got"
  [[ $want != "$got" ]] || { echo "  ACCEPTED (this is a failure)"; exit 1; }
  echo "  rejected: mismatch"
  echo
  echo "tampered download rejected"
  exit 0
fi

echo
echo "\$ cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json ..."
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp "^https://github.com/$repo/\\.github/workflows/release\\.yml@refs/tags/v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com 2>&1 | sed 's/^/  /'

echo
echo "\$ gh attestation verify $asset --repo $repo"
# Without a terminal gh prints nothing on success, so show what was proven.
gh attestation verify "$asset" --repo "$repo" --format json \
  --jq '.[0].verificationResult.signature.certificate |
        "verified, built by:",
        "  workflow  \(.buildSignerURI)",
        "  commit    \(.sourceRepositoryDigest)",
        "  runner    \(.runnerEnvironment)"' | sed 's/^/  /'

echo
echo "\$ sha256 check against the signed SHA256SUMS"
want=$(awk -v f="$asset" '$2 == f {print $1}' SHA256SUMS)
got=$(sha256 "$asset" | cut -d' ' -f1)
printf '  signed  %s\n  actual  %s\n' "$want" "$got"
[[ $want == "$got" ]] && echo "  match" || { echo "  MISMATCH"; exit 1; }

if [[ $ext == tar.gz && $target == *$(uname -m | sed 's/arm64/aarch64/')* && $target == *$(uname -s | tr '[:upper:]' '[:lower:]' | sed 's/darwin/apple-darwin/')* ]]; then
  tar -xzf "$asset"
  bin=$(echo cipherproof-*/cipherproof)
  xattr -d com.apple.quarantine "$bin" 2>/dev/null || true
  echo
  echo "\$ ./cipherproof version && ./cipherproof site example.com"
  "$bin" version | sed 's/^/  /'
  "$bin" site example.com | sed 's/^/  /'
  if "$bin" help | grep -q '^  btc'; then
    echo
    echo "\$ ./cipherproof btc bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0   # offline"
    "$bin" btc bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0 | sed 's/^/  /' || true
  fi
  if "$bin" help | grep -q '^  keys'; then
    # A throwaway key made just for this check: the public half is read,
    # the private half must be refused.
    ssh-keygen -q -t ed25519 -N '' -C verify -f "$dir/throwaway"
    echo
    echo "\$ ./cipherproof keys throwaway.pub throwaway   # fresh key; the private half must be refused"
    "$bin" keys throwaway.pub throwaway | sed 's/^/  /' || true
  fi
fi
echo
echo "verified"
