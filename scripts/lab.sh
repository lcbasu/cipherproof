#!/usr/bin/env bash
# Runs `cipherproof site` against local OpenSSL servers whose configuration
# is known in advance, and checks each verdict. No internet needed.
#
# Usage: scripts/lab.sh
# Env:   CIPHERPROOF  path to the binary (default: target/release/cipherproof)
#        OPENSSL      an OpenSSL >= 3.5 with ML-KEM (default: openssl)
set -euo pipefail

cipherproof=${CIPHERPROOF:-target/release/cipherproof}
openssl=${OPENSSL:-openssl}
dir=$(mktemp -d)
pids=()
cleanup() {
  { kill "${pids[@]}"; wait "${pids[@]}"; } 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT

"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -days 1 -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null

# name | port | s_server flags | expected verdict | expected detail
cases=(
  "hybrid-only|14431|-tls1_3 -groups X25519MLKEM768|ready|X25519MLKEM768"
  "pq-preferred|14432|-tls1_3 -serverpref -groups X25519MLKEM768:X25519|ready|X25519MLKEM768"
  "classical-only|14433|-tls1_3 -groups X25519:P-256|quantum-vulnerable|x25519"
  "classical-preferred|14434|-tls1_3 -serverpref -groups X25519:X25519MLKEM768|quantum-vulnerable|accepts X25519MLKEM768"
  "tls12-only|14435|-tls1_2|quantum-vulnerable|TLS 1.2 only"
)

for c in "${cases[@]}"; do
  IFS='|' read -r _ port flags _ _ <<<"$c"
  # shellcheck disable=SC2086
  "$openssl" s_server -accept "$port" -cert "$dir/cert.pem" -key "$dir/key.pem" \
    $flags -www -quiet >/dev/null 2>&1 &
  pids+=($!)
done
# Wait until every server accepts connections (up to 5 s each) rather than
# guessing with a fixed sleep.
for c in "${cases[@]}"; do
  IFS='|' read -r name port _ _ _ <<<"$c"
  for _ in $(seq 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && continue 2
    sleep 0.1
  done
  echo "lab: $name server never came up on port $port" >&2
  exit 2
done

printf '# cipherproof lab\n'
printf '# cipherproof %s (%s)\n' "$("$cipherproof" version | awk '{print $2}')" \
  "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
printf '# openssl   %s\n' "$("$openssl" version)"
printf '# machine   %s\n\n' "$(uname -sm)"
printf '%-20s %-52s %-20s %s\n' SERVER "OPENSSL s_server FLAGS" VERDICT PASS

pass=0
for c in "${cases[@]}"; do
  IFS='|' read -r name port flags want detail <<<"$c"
  line=$("$cipherproof" site "127.0.0.1:$port" 2>&1 || true)
  got=$(awk '{print $2}' <<<"$line")
  if [[ $got == "$want" && $line == *"$detail"* ]]; then
    ok=yes; pass=$((pass + 1))
  else
    ok="NO  ($line)"
  fi
  printf '%-20s %-52s %-20s %s\n' "$name" "$flags" "$got" "$ok"
done

printf '\n%d of %d pass\n' "$pass" "${#cases[@]}"
[[ $pass -eq ${#cases[@]} ]]
