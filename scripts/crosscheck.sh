#!/usr/bin/env bash
# Cross-checks every `cipherproof site` verdict against OpenSSL.
#
# For each host, OpenSSL connects the way a current browser does: it sends
# key shares for X25519MLKEM768 and X25519 and lists the other groups. If the
# group OpenSSL ends up with is post-quantum, cipherproof must say "ready";
# if it is classical or the server only speaks TLS 1.2, cipherproof must say
# "quantum-vulnerable". Any disagreement is printed and fails the script.
#
# Usage: scripts/crosscheck.sh [hosts-file]
# Env:   CIPHERPROOF  path to the binary (default: target/release/cipherproof)
#        OPENSSL      an OpenSSL >= 3.5 with ML-KEM (default: openssl)
set -euo pipefail

hosts_file=${1:-"$(dirname "$0")/hosts.txt"}
cipherproof=${CIPHERPROOF:-target/release/cipherproof}
openssl=${OPENSSL:-openssl}
groups='*X25519MLKEM768:*X25519:SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256:P-384'

# macOS has no `timeout`; perl's alarm works everywhere.
with_timeout() { perl -e 'alarm shift; exec @ARGV' "$@"; }

# What OpenSSL negotiated: a group name (X25519MLKEM768, X25519, ECDH P-256...),
# "TLS1.2", or "none".
openssl_group() {
  local host=$1 port=$2 out
  out=$(with_timeout 15 "$openssl" s_client -connect "$host:$port" -servername "$host" \
        -groups "$groups" </dev/null 2>&1 || true)
  if grep -q 'Negotiated TLS1.3 group:' <<<"$out"; then
    sed -n 's/.*Negotiated TLS1.3 group: *//p' <<<"$out" | head -1
  elif grep -qE 'Protocol *: *TLSv1\.2|New, TLSv1\.2' <<<"$out"; then
    echo TLS1.2
  elif grep -q 'Peer Temp Key:' <<<"$out"; then
    # Classical groups are reported as the peer's ephemeral key instead.
    sed -n 's/.*Peer Temp Key: *\([^,]*\).*/\1/p' <<<"$out" | head -1
  else
    echo none
  fi
}

expected_for() {
  case $1 in
    *MLKEM*) echo ready ;;
    none) echo unknown ;;
    *) echo quantum-vulnerable ;;
  esac
}

printf '# cipherproof crosscheck\n'
printf '# date      %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '# cipherproof %s (%s)\n' "$("$cipherproof" version | awk '{print $2}')" \
  "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
printf '# openssl   %s\n' "$("$openssl" version)"
printf '# machine   %s\n\n' "$(uname -sm)"
printf '%-22s %-20s %-20s %s\n' HOST CIPHERPROOF OPENSSL MATCH

total=0 agree=0
while read -r target; do
  [[ -z $target || $target == \#* ]] && continue
  if [[ $target == \[* ]]; then
    echo "crosscheck: bracketed IPv6 is not supported here: $target" >&2
    exit 2
  fi
  host=${target%%:*}
  port=${target##*:}; [[ $port == "$host" ]] && port=443
  total=$((total + 1))

  ours=$("$cipherproof" site "$target" 2>&1 | awk '{print $2}' || true)
  theirs=$(openssl_group "$host" "$port")
  want=$(expected_for "$theirs")

  if [[ $ours == "$want" ]]; then
    agree=$((agree + 1)); mark=yes
  else
    mark=NO
  fi
  printf '%-22s %-20s %-20s %s\n' "$host" "$ours" "$theirs" "$mark"
done <"$hosts_file"

printf '\n%d of %d agree\n' "$agree" "$total"
[[ $agree -eq $total ]]
