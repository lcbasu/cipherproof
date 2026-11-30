# Evidence

Real runs, not mock-ups. Each image is rendered from the `.txt` log next to
it, so the picture and the text are the same run. Every header records the
date (UTC), the commit, the machine and the OpenSSL version. Re-run any of
them yourself; the scripts are in [`scripts/`](../scripts).

## 30 November 2026 · macOS arm64 · OpenSSL 4.1.0

### 1. Lab: servers with known answers

Five local `openssl s_server` instances, each configured so the right verdict
is known before cipherproof runs. This is the test that matters most: no
internet, no guessing what a CDN is doing. The `classical-preferred` server
supports ML-KEM but prefers X25519; cipherproof has to notice both.

![lab run](lab-2026-11-30.png)

`scripts/lab.sh` · [log](lab-2026-11-30.txt). It also runs in CI on every pull
request, inside Alpine with OpenSSL 3.5.9, so a second OpenSSL version agrees too ([proof workflow](../.github/workflows/proof.yml)).

### 2. Crosscheck: 25 public sites vs OpenSSL

For each site, OpenSSL connects like a current browser (key shares for
X25519MLKEM768 and X25519). Whatever group OpenSSL lands on decides the
expected verdict, and cipherproof's answer has to match it.

![crosscheck run](crosscheck-2026-11-30.png)

`scripts/crosscheck.sh` · [log](crosscheck-2026-11-30.txt). It runs again
every Monday in CI; the results are public in the job summary of the
[proof workflow](https://github.com/lcbasu/cipherproof/actions/workflows/proof.yml).

### 3. Footprint

Binary size, dependency count, `unsafe` count, peak memory and wall time for
one check, and the bare-metal targets the core builds for.

![footprint run](footprint-2026-11-30.png)

`scripts/footprint.sh` · [log](footprint-2026-11-30.txt). Wall time is
almost all network: about 0.03 s to a nearby CDN edge, about 0.2 s to a
server farther away. The ~9 MB peak RSS is mostly the process itself on
macOS, not cipherproof's data.

### 4. Tests

All 27 tests and doctests, including "every truncated prefix of a valid reply
is an error, never a panic".

![test run](tests-2026-11-30.png)

`cargo test --workspace --locked` · [log](tests-2026-11-30.txt)

### 5. Fuzzing: 500 million hostile inputs, zero crashes

libFuzzer with a TLS dictionary, five minutes per target. The parser target
also checks two properties on every input: a complete answer doesn't change
when more bytes arrive, and `Incomplete` is only ever returned for something
that looks like a TLS handshake or alert record, so the CLI never waits on junk.

| Target | Inputs | Per second | Crashes |
|---|---|---|---|
| `parse_server_response` | 309,954,176 | ~1.03 M | 0 |
| `client_hello` | 190,723,239 | ~0.63 M | 0 |

![parser fuzz run](fuzz-parse_server_response-2026-11-30.png)
![hello writer fuzz run](fuzz-client_hello-2026-11-30.png)

`cd fuzz && cargo +nightly fuzz run parse_server_response -- -max_total_time=300 -dict=tls.dict`
· logs: [parser](fuzz-parse_server_response-2026-11-30.txt),
[hello](fuzz-client_hello-2026-11-30.txt). CI fuzzes each target for 60 s
on every pull request. The `rss` figure is libFuzzer's own corpus and
bookkeeping, not the parser.

### 6. Release v0.1.0: verified, tamper-tested, rebuilt

Every v0.1.0 binary was built by the public
[release workflow](https://github.com/lcbasu/cipherproof/actions/runs/46351031787).
These three runs check that from the outside.

**Verify a download** the way a stranger would: in an empty directory, with
`curl`. The keyless Sigstore signature on `SHA256SUMS` checks out, the GitHub
attestation names the workflow, tag and commit that built the archive, the
checksum matches, and the binary runs.

![release verification](release-verify-2026-11-30.png)

**Tamper test.** Append one byte to the same download and both checks reject
it. A verification that can't fail isn't one.

![tampered download rejected](release-tamper-2026-11-30.png)

**Rebuild it yourself.** Clone the tag, build in the same pinned image on this
Mac, and compare with the binary GitHub Actions published. Same bytes, from a
different machine, OS and directory.

![independent rebuild](release-reproduce-2026-11-30.png)

`scripts/verify-release.sh v0.1.0 <target>` · `TAMPER=1 scripts/verify-release.sh …` ·
`scripts/reproduce.sh v0.1.0 aarch64` · logs:
[verify](release-verify-2026-11-30.txt), [tamper](release-tamper-2026-11-30.txt),
[reproduce](release-reproduce-2026-11-30.txt)

### 8. Bitcoin: three-way crosscheck on public addresses

Each address is checked three ways: cipherproof with mempool.space as the
data source, cipherproof with blockstream.info, and the exposure rule written
again from scratch in a few lines of Python on blockstream.info's raw JSON.
Only well-known public addresses are used (two exchange cold wallets, the
BIP-173 and BIP-350 examples, the genesis address), never private users'.

![btc crosscheck](btc-crosscheck-2026-11-30.png)

Offline, the default: Taproot is decided from the address alone, other types
say what they need, and a one-character typo fails the checksum.

![btc offline](btc-offline-2026-11-30.png)

The two new parsers were fuzzed too:

| Target | Inputs | Crashes |
|---|---|---|
| `btc_address` | 228,334,534 | 0 |
| `esplora_stats` | 155,126,479 | 0 |

![address fuzz run](fuzz-btc_address-2026-11-30.png)

`scripts/btc-crosscheck.sh` · logs: [crosscheck](btc-crosscheck-2026-11-30.txt),
[offline](btc-offline-2026-11-30.txt), [address fuzz](fuzz-btc_address-2026-11-30.txt),
[reply fuzz](fuzz-esplora_stats-2026-11-30.txt). Address parsing is also
checked against every BIP-173 and BIP-350 test vector in the unit tests.

## What this does not prove

- **One address at a time.** `btc` sees an address's own history; a key
  made public some other way (an old pay-to-public-key output, reuse across
  address types) isn't detected. The genesis address shows this: its key is
  famous, but the address itself has never been spent from.
- **Sites change.** A public site's verdict is true for the date in the
  header. That's why the crosscheck reruns weekly in CI.
- **Only Linux binaries are reproducible.** macOS and Windows builds are
  attested and signed, but nobody has rebuilt them independently yet.
- **Fuzzing finds bugs, it can't prove their absence.** Bounded Kani proofs
  that the parser can't panic are the next step.
- **Agreement with OpenSSL is not a proof of correctness.** It shows two
  independent implementations reach the same answer. The lab is the stronger
  check, because there the right answer is fixed in advance.
