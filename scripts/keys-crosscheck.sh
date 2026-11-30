#!/usr/bin/env bash
# Generates fresh throwaway keys with ssh-keygen and gpg, then checks that
# `cipherproof keys` reports the same algorithm and size as the tool that made
# each key (`ssh-keygen -l`, `gpg --with-colons`). Nothing touches your real
# ~/.ssh or ~/.gnupg: everything lives in a temp directory that is deleted.
#
# Usage: scripts/keys-crosscheck.sh
# Needs: bash 4+, ssh-keygen, gpg (2.5+ also tests Kyber subkeys)
set -euo pipefail

cipherproof=$(cd "$(dirname "${CIPHERPROOF:-target/release/cipherproof}")" && pwd)/$(basename "${CIPHERPROOF:-target/release/cipherproof}")
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GNUPGHOME="$dir/gnupg"
mkdir -m 700 "$GNUPGHOME" "$dir/ssh"

printf '# cipherproof keys crosscheck\n# date      %s\n# cipherproof %s (%s)\n# machine   %s\n# tools     %s; %s\n\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$("$cipherproof" version | awk '{print $2}')" \
  "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" "$(uname -sm)" \
  "$(ssh -V 2>&1)" "$(gpg --version | head -1)"
printf '%-26s %-24s %-24s %s\n' KEY "TOOL SAYS" "CIPHERPROOF SAYS" AGREE

total=0 agree=0
check() { # label, expected, actual
  total=$((total + 1))
  if [[ $2 == "$3" ]]; then agree=$((agree + 1)); ok=yes; else ok=NO; fi
  printf '%-26s %-24s %-24s %s\n' "$1" "$2" "$3" "$ok"
}

# --- SSH: ssh-keygen -l is the reference.
for spec in rsa:1024 rsa:2048 rsa:3072 rsa:4096 ecdsa:256 ecdsa:384 ecdsa:521 ed25519:0; do
  t=${spec%%:*} b=${spec##*:}
  f="$dir/ssh/$t-$b"
  if [[ $b == 0 ]]; then ssh-keygen -q -t "$t" -N '' -C x -f "$f"; else ssh-keygen -q -t "$t" -b "$b" -N '' -C x -f "$f"; fi
  read -r bits _ _ type < <(ssh-keygen -l -f "$f.pub")
  case $type in
    "(RSA)") want="RSA-$bits" ;;
    "(ECDSA)") want="ECDSA P-$bits" ;;
    "(ED25519)") want="Ed25519" ;;
    *) want="?" ;;
  esac
  # cipherproof exits 1 for weak keys and 3 for refusals, on purpose.
  got=$({ "$cipherproof" keys "$f.pub" || true; } | awk '{print $3, $4}' | sed 's/ sign$//; s/ encrypt$//')
  label="ssh $t"; [[ $b == 0 ]] || label="$label $b"
  check "$label" "$want" "$got"
  # The private half must be refused without being parsed.
  out=$("$cipherproof" keys "$f" || true)
  [[ $out == *"refused: this is a private key"* ]] && r=refused || r=READ
  check "$label (private)" refused "$r"
done

# --- OpenPGP: gpg --with-colons is the reference (field 3 bits, 4 algo, 17 curve).
gen() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@" 2>/dev/null; }
gen --quick-gen-key "rsa1024 <a@example.invalid>" rsa1024 default never
gen --quick-gen-key "rsa3072 <b@example.invalid>" rsa3072 default never
gen --quick-gen-key "dsa2048 <c@example.invalid>" dsa2048 default never || true
gen --quick-gen-key "ed25519 <d@example.invalid>" ed25519 default never
fpr=$(gpg --list-keys --with-colons d@example.invalid 2>/dev/null | awk -F: '/^fpr/{print $10; exit}')
gen --quick-add-key "$fpr" cv25519 encr never
gen --quick-add-key "$fpr" ky768_cv25519 encr never || true # GnuPG 2.5+

gpg --export 2>/dev/null > "$dir/ring.gpg"
mapfile -t ours < <({ "$cipherproof" keys "$dir/ring.gpg" || true; } | awk '{
  for (i = 1; i <= NF; i++) if ($i ~ /^(ready|weak|quantum-vulnerable|unknown)$/) break
  s = $(i + 1); if ($(i + 2) != "sign" && $(i + 2) != "encrypt") s = s " " $(i + 2)
  if ($(i + 3) == "(GnuPG)") s = s " " $(i + 3)
  print s }')
n=0
while IFS=: read -r kind _ bits algo _ _ _ _ _ _ _ _ _ _ _ _ curve _; do
  [[ $kind == pub || $kind == sub ]] || continue
  case $algo in
    1) want="RSA-$bits" ;;
    17) want="DSA-$bits" ;;
    16 | 20) want="ElGamal-$bits" ;;
    22) [[ $curve == ed25519 ]] && want="Ed25519" || want="EdDSA $curve" ;;
    18) [[ $curve == cv25519 ]] && want="ECDH Curve25519" || want="ECDH $curve" ;;
    8) want="ML-KEM hybrid (GnuPG)" ;;
    *) want="algo $algo" ;;
  esac
  check "gpg $kind algo $algo" "$want" "${ours[$n]:-missing}"
  n=$((n + 1))
done < <(gpg --list-keys --with-colons 2>/dev/null)

printf '\n%d of %d agree\n' "$agree" "$total"
[[ $agree -eq $total ]]
