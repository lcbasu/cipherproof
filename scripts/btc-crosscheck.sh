#!/usr/bin/env bash
# Cross-checks `cipherproof btc --online` three ways for each address:
#   1. cipherproof with mempool.space as the data source
#   2. cipherproof with blockstream.info as the data source
#   3. the exposure rule re-implemented in a few lines of Python, on
#      blockstream.info's raw JSON
# All three must agree. Addresses are well-known public ones (exchange cold
# wallets, BIP test vectors, the genesis address), never private users'.
#
# Usage: scripts/btc-crosscheck.sh [addresses-file]
# Needs: curl, python3
set -euo pipefail

file=${1:-"$(dirname "$0")/btc-addresses.txt"}
cipherproof=${CIPHERPROOF:-target/release/cipherproof}

independent() {
  curl -sSf "https://blockstream.info/api/address/$1" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
addr = sys.argv[1].lower()
c, m = d["chain_stats"], d["mempool_stats"]
balance = c["funded_txo_sum"] + m["funded_txo_sum"] - c["spent_txo_sum"] - m["spent_txo_sum"]
spent = c["spent_txo_count"] + m["spent_txo_count"]
exposed = addr.startswith(("bc1p", "tb1p")) or spent > 0
print("quantum-vulnerable" if exposed and balance > 0 else "ready")
' "$1"
}

verdict() { "$cipherproof" btc --esplora "$1" "$2" 2>/dev/null | awk '{print $2}' || true; }

printf '# cipherproof btc crosscheck\n# date      %s\n# cipherproof %s (%s)\n# machine   %s\n\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$("$cipherproof" version | awk '{print $2}')" \
  "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" "$(uname -sm)"
printf '%-24s %-19s %-19s %-19s %s\n' ADDRESS MEMPOOL.SPACE BLOCKSTREAM.INFO "PYTHON (RULE)" AGREE

total=0 agree=0
while read -r address label; do
  [[ -z $address || $address == \#* ]] && continue
  total=$((total + 1))
  a=$(verdict https://mempool.space/api "$address")
  b=$(verdict https://blockstream.info/api "$address")
  c=$(independent "$address")
  short="${address:0:10}...${address: -6}"
  if [[ $a == "$b" && $b == "$c" ]]; then agree=$((agree + 1)); ok=yes; else ok=NO; fi
  printf '%-24s %-19s %-19s %-19s %s   %s\n' "$short" "$a" "$b" "$c" "$ok" "$label"
done <"$file"

printf '\n%d of %d agree\n' "$agree" "$total"
[[ $agree -eq $total ]]
