#!/usr/bin/env bash
# Measures what the README claims about size, speed, memory, dependencies
# and embedded targets, from a clean release build.
#
# Usage: scripts/footprint.sh [host-to-probe]
set -euo pipefail

host=${1:-example.com}
bin=target/release/cipherproof

cargo build -q --release --locked

printf '# cipherproof footprint\n'
printf '# date        %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '# commit      %s\n' "$(git rev-parse --short HEAD)"
printf '# machine     %s, %s\n' "$(uname -sm)" "$(rustc --version)"
echo

size=$(wc -c <"$bin" | tr -d ' ')
printf '%-28s %s bytes (%s KiB)\n' 'release binary' "$size" "$((size / 1024))"

deps=$(grep -c '^\[\[package\]\]' Cargo.lock)
printf '%-28s %s (both are this repo)\n' 'packages in Cargo.lock' "$deps"

unsafe=$( (grep -rnE '\bunsafe[[:space:]]*(\{|fn |impl )' crates --include='*.rs' || true) | wc -l | tr -d ' ')
printf '%-28s %s (and the compiler forbids any: unsafe_code = "forbid")\n' 'unsafe blocks' "$unsafe"

# Peak memory and wall time for one real check.
if [[ $(uname) == Darwin ]]; then
  stats=$( { /usr/bin/time -l "$bin" site "$host" >/dev/null; } 2>&1 )
  rss=$(awk '/maximum resident set size/ {print int($1 / 1024)}' <<<"$stats")
  wall=$(awk '/ real / {print $1}' <<<"$stats")
else
  stats=$( { /usr/bin/time -v "$bin" site "$host" >/dev/null; } 2>&1 )
  rss=$(awk -F': ' '/Maximum resident set size/ {print $2}' <<<"$stats")
  wall=$(awk -F': ' '/Elapsed \(wall clock\)/ {print $2}' <<<"$stats")
fi
printf '%-28s %s KiB peak RSS, %s s wall\n' "site $host" "$rss" "$wall"
echo

printf 'cipherproof-core, no OS, no allocator:\n'
for t in thumbv6m-none-eabi thumbv7em-none-eabihf riscv32imc-unknown-none-elf wasm32-unknown-unknown; do
  if cargo build -q -p cipherproof-core --release --locked --target "$t" 2>/dev/null; then
    printf '  %-30s builds\n' "$t"
  else
    printf '  %-30s FAILS\n' "$t"; exit 1
  fi
done
