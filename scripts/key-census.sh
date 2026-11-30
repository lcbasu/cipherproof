#!/usr/bin/env bash
# Developer key census: how many of GitHub's most-followed developers still
# publish weak or harvestable keys?
#
# Privacy rules, enforced by how this script is written:
#   - Only public data: GitHub's search API and the public
#     https://github.com/<user>.keys and .gpg endpoints.
#   - Logins are used only to fetch, and live in a temp directory that is
#     deleted on exit. Files are named by number, not by user.
#   - Output is aggregate counts only. No login, key or per-user result is
#     printed or saved.
#   - Polite: two requests at a time, with an identifying User-Agent.
#
# Usage: scripts/key-census.sh            # top 1,000 by followers
#        CENSUS_LIMIT=20 scripts/key-census.sh
# Needs: bash 4+, gh (authenticated), curl, awk
set -euo pipefail

limit=${CENSUS_LIMIT:-1000}
cipherproof=$(cd "$(dirname "${CIPHERPROOF:-target/release/cipherproof}")" && pwd)/$(basename "${CIPHERPROOF:-target/release/cipherproof}")
ua="cipherproof-key-census (aggregate research; https://github.com/lcbasu/cipherproof)"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/ssh" "$dir/gpg" "$dir/blocks"
: >"$dir/failed"
: >"$dir/unexportable"

query='type:user followers:>1000'
printf '# cipherproof developer key census (aggregate only)\n'
printf '# date      %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '# cipherproof %s (%s)\n' "$("$cipherproof" version | awk '{print $2}')" \
  "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
printf '# sample    top %d GitHub users by followers (search: "%s")\n' "$limit" "$query"
printf '# source    public https://github.com/<user>.keys and .gpg; no names kept\n\n'

# 1. The sample: logins, in a temp file only.
pages=$(((limit + 99) / 100))
for ((p = 1; p <= pages; p++)); do
  gh api -X GET search/users -f q="$query" -f sort=followers -f order=desc \
    -f per_page=100 -f page="$p" --jq '.items[].login'
done | head -n "$limit" >"$dir/users"
users=$(wc -l <"$dir/users" | tr -d ' ')

# 2. Fetch, two at a time, saved by line number.
fetch() {
  local i=$1 login=$2
  curl -sSf --max-time 20 -A "$ua" "https://github.com/$login.keys" -o "$dir/ssh/$i" 2>/dev/null || echo "$i" >>"$dir/failed"
  curl -sSf --max-time 20 -A "$ua" "https://github.com/$login.gpg" -o "$dir/gpg/$i" 2>/dev/null || echo "$i" >>"$dir/failed"
}
export -f fetch
export dir ua
awk '{print NR, $0}' "$dir/users" | xargs -P 2 -n 2 bash -c 'fetch "$0" "$1"'
rm -f "$dir/users" # logins are no longer needed

# 3. Rate every key with cipherproof keys --tsv; tag each line with the
#    user's number so per-user facts can be counted, then drop the number.
results="$dir/results"
: >"$results"
for f in "$dir"/ssh/*; do
  i=$(basename "$f")
  [[ -s $f ]] || continue
  { "$cipherproof" keys --tsv "$f" || true; } | awk -v u="$i" -F'\t' '{print u "\tssh\t" $2 "\t" $3 "\t" $4 "\t" $5}' >>"$results"
done
for f in "$dir"/gpg/*; do
  i=$(basename "$f")
  grep -q "hasn't uploaded any GPG keys" "$f" && continue
  # One file per armored block: GitHub concatenates a user's keys.
  awk -v d="$dir/blocks" -v u="$i" '/-----BEGIN PGP PUBLIC KEY BLOCK-----/{n++} n{print > (d "/" u "." n)}' "$f"
  for b in "$dir/blocks/$i".*; do
    [[ -e $b ]] || continue
    # GitHub's placeholder for keys it can't serve: no key material inside.
    if grep -q "couldn't be exported" "$b"; then
      echo "$i" >>"$dir/unexportable"
      continue
    fi
    { "$cipherproof" keys --tsv "$b" || true; } | awk -v u="$i" -F'\t' '{print u "\tpgp\t" $2 "\t" $3 "\t" $4 "\t" $5}' >>"$results"
  done
done

# 4. Aggregate. Columns: user, kind, verdict, algorithm, role, act-now.
failed=$(sort -u "$dir/failed" | wc -l | tr -d ' ')
unexportable=$(sort -u "$dir/unexportable" | wc -l | tr -d ' ')
awk -F'\t' -v users="$users" -v failed="$failed" -v unexportable="$unexportable" '
function pct(a, b) { return b ? sprintf("%5.1f%%", 100 * a / b) : "    -" }
$3 == "error" { errors[$2]++; next }
{
  key[$2]++; byalgo[$2 SUBSEP $4]++; has[$2 SUBSEP $1] = 1
  if ($3 == "weak") { weak[$2]++; weakuser[$2 SUBSEP $1] = 1 }
  if ($2 == "pgp" && $5 == "encrypt") {
    enc++; encuser[$1] = 1
    if ($6 == "yes") { harvest++; harvestuser[$1] = 1 }
    if ($3 == "ready") { pqenc++; pquser[$1] = 1 }
  }
}
END {
  for (k in has) { split(k, p, SUBSEP); people[p[1]]++ }
  for (k in weakuser) { split(k, p, SUBSEP); weakpeople[p[1]]++ }
  for (u in harvestuser) nh++
  for (u in pquser) npq++
  for (u in encuser) ne++

  printf "%-44s %8s\n", "Users sampled", users
  printf "%-44s %8s\n", "Fetches that failed (excluded)", failed
  print ""
  printf "SSH\n"
  printf "  %-42s %8d  %s of sample\n", "users with at least one SSH key", people["ssh"], pct(people["ssh"], users)
  printf "  %-42s %8d\n", "keys", key["ssh"]
  printf "  %-42s %8d  %s of those users\n", "users with a WEAK key (DSA, RSA < 2048)", weakpeople["ssh"], pct(weakpeople["ssh"], people["ssh"])
  printf "  %-42s %8d  %s of keys\n", "weak keys", weak["ssh"], pct(weak["ssh"], key["ssh"])
  printf "  by algorithm:\n"
  for (k in byalgo) { split(k, p, SUBSEP); if (p[1] == "ssh") printf "    %-40s %8d  %s\n", p[2], byalgo[k], pct(byalgo[k], key["ssh"]) | "sort -k1,1"; }
  close("sort -k1,1")
  printf "  %-42s %8d\n", "lines that did not parse", errors["ssh"]
  print ""
  printf "OpenPGP\n"
  printf "  %-42s %8d  %s of sample\n", "users with at least one OpenPGP key", people["pgp"], pct(people["pgp"], users)
  printf "  %-42s %8d\n", "keys and subkeys", key["pgp"]
  printf "  %-42s %8d  %s of those users\n", "users with a WEAK key", weakpeople["pgp"], pct(weakpeople["pgp"], people["pgp"])
  printf "  %-42s %8d  %s of those users\n", "users with an encryption key", ne, pct(ne, people["pgp"])
  printf "  %-42s %8d  %s of those users\n", "users with a HARVESTABLE encryption key", nh, pct(nh, people["pgp"])
  printf "  %-42s %8d  %s of those users\n", "users with a post-quantum encryption key", npq, pct(npq, people["pgp"])
  printf "  by algorithm:\n"
  for (k in byalgo) { split(k, p, SUBSEP); if (p[1] == "pgp") printf "    %-40s %8d  %s\n", p[2], byalgo[k], pct(byalgo[k], key["pgp"]) | "sort -k1,1"; }
  close("sort -k1,1")
  printf "  %-42s %8d\n", "keys that did not parse", errors["pgp"]
  printf "  %-42s %8d\n", "users whose keys GitHub can\x27t export", unexportable
}' "$results"
