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

### 6. Releases: verified, tamper-tested, rebuilt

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

**v0.2.0, same three checks.** Released after `btc` and the Kani proofs
merged ([release run](https://github.com/lcbasu/cipherproof/actions/runs/46365839745),
CI reproduced `e2225dad…`). The downloaded binary verifies and runs both
checks, the tampered copy is rejected, and the Linux ARM64 binary rebuilt on
this Mac matches the published one byte for byte (`2433b537…`).

![v0.2.0 verification](release-v0.2.0-verify-2026-11-30.png)
![v0.2.0 tamper test](release-v0.2.0-tamper-2026-11-30.png)
![v0.2.0 independent rebuild](release-v0.2.0-reproduce-2026-11-30.png)

Logs: [verify](release-v0.2.0-verify-2026-11-30.txt),
[tamper](release-v0.2.0-tamper-2026-11-30.txt),
[reproduce](release-v0.2.0-reproduce-2026-11-30.txt)

**v0.3.0, same checks, now including `keys`.**
([release run](https://github.com/lcbasu/cipherproof/actions/runs/46378733760),
CI reproduced `8be515e0…`.) The downloaded binary verifies (attested commit
`dd555ed`, the tag's commit), runs `site`, `btc` and `keys` (reading a fresh
throwaway public key and refusing its private half), the tampered copy is
rejected, and the Linux ARM64 binary rebuilt on this Mac matches the
published one byte for byte (`687706b3…`).

![v0.3.0 verification](release-v0.3.0-verify-2026-11-30.png)
![v0.3.0 tamper test](release-v0.3.0-tamper-2026-11-30.png)
![v0.3.0 independent rebuild](release-v0.3.0-reproduce-2026-11-30.png)

Logs: [verify](release-v0.3.0-verify-2026-11-30.txt),
[tamper](release-v0.3.0-tamper-2026-11-30.txt),
[reproduce](release-v0.3.0-reproduce-2026-11-30.txt)

### 7. Kani: bounded proofs that the parser can't panic

Fuzzing samples inputs; [Kani](https://github.com/model-checking/kani) checks
all of them up to a bound. Each harness hands the code symbolic bytes and
lengths, and Kani proves that no path panics, slices out of bounds or
overflows, and that the stated property holds. A proof holds only within
its bound.

| Harness | Proves | Bound | Time |
|---|---|---|---|
| `parse_server_response_never_panics` | No panic, for every input | every byte value, every length 0..=128 bytes (header, a `ServerHello` and up to 19 extensions) | 299 s |
| `reader_matches_model` | `u8`, `u16`, `u24`, `take` and `nested` never panic, return exactly the next bytes of the input (same memory, never outside it) and fail exactly when a reference model says so | any 4 chained calls, any `n` and `width`, inputs 0..=12 bytes | 47 s |
| `writer_prefixes_hold_their_lengths` | `begin`/`finish` never panic, nested two deep; each `finish` writes exactly the bytes written since its `begin`; refusals leave the cursor unchanged | any widths, any body sizes, buffers 0..=12 bytes | 10 s |
| `writer_rejects_lengths_that_overflow_the_prefix` | A body too long for its prefix is `BadLength` and leaves the prefix zeroed; one that fits is written exactly | widths 1, 2 and 3, every body 0..=257 bytes | 2 s |
| `client_hello_write_boundary_shapes` | No panic; on `Ok(n)` the record length is `n - 5` and the handshake length `n - 9`; one byte short is `BufferTooSmall`; out-of-range shapes are `BadLength` | every random, session id, name byte and group code, at fixed shapes: smallest (139 B) and largest (492 B) hello, each one byte short, and 254-byte name, 0 and 33 groups | 149 s |

![kani run](kani-2026-11-30.png)

`cargo kani -p cipherproof-core --output-format terse` · [log](kani-2026-11-30.txt).
Kani 0.68.0, CBMC 6.11.0. CI reruns the proofs whenever `crates/core` changes, and weekly ([kani workflow](../.github/workflows/kani.yml)).
Times are from a shared, heavily loaded Mac and vary run to run. The
"unsupported constructs" warning is harmless here: Kani fails any harness
that reaches one, and all five pass.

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

### 9. Keys: checked against the tools that made them

Every run generates fresh throwaway keys with `ssh-keygen` and `gpg` in a
temporary directory (never `~/.ssh` or `~/.gnupg`), then compares what
cipherproof reports with what the generating tool reports (`ssh-keygen -l`,
`gpg --with-colons`). Each SSH private key is also offered to cipherproof,
which has to refuse it.

![keys crosscheck](keys-crosscheck-2026-11-30.png)

The OpenPGP parser is also tested on the RFC 9980 sample key (Ed25519 with an
ML-KEM-768+X25519 subkey, from the IETF document), and both new parsers were
fuzzed:

| Target | Inputs | Crashes |
|---|---|---|
| `ssh_line` | 63,286,200 | 0 |
| `pgp_key` | 23,112,317 | 0 |

`scripts/keys-crosscheck.sh` · logs: [crosscheck](keys-crosscheck-2026-11-30.txt),
[SSH fuzz](fuzz-ssh_line-2026-11-30.txt), [OpenPGP fuzz](fuzz-pgp_key-2026-11-30.txt)

### 10. Developer key census: GitHub's 1,000 most-followed developers

What `cipherproof keys` finds on the public SSH and OpenPGP keys of the top
1,000 GitHub users by followers, published as **aggregate counts only**. The
script never writes down a login, a key or any one person's result: keys are
fetched into a numbered temp directory that is deleted at the end, and only
totals come out.

| | Users | Share |
|---|---|---|
| Publish at least one SSH key | 607 of 1,000 | 60.7% |
| …with a weak SSH key (RSA-1024) | 3 of 607 | 0.5% |
| Publish at least one OpenPGP key | 162 of 1,000 | 16.2% |
| …with a **harvestable** encryption key | 151 of 162 | **93.2%** |
| …with a post-quantum encryption key | 0 of 162 | **0%** |
| …with a weak OpenPGP key (DSA of any size, or RSA/ElGamal under 2048) | 6 of 162 | 3.7% |

SSH keys are mostly modern: 71.0% Ed25519, 25.8% RSA-2048 to 4096, 14
FIDO security keys, and 3 RSA-1024 keys. OpenPGP is where the exposure is: every published
encryption key is RSA, ElGamal or Curve25519, and none is ML-KEM.

![key census](key-census-2026-11-30.png)

`scripts/key-census.sh` · [log](key-census-2026-11-30.txt). 0 fetch failures,
0 parse errors; 61 users had a key GitHub itself reports it can't export,
counted separately and not rated.

What it means, and what it doesn't:

- **The sample is the most-followed accounts, not all developers.** It says
  what the most visible developers publish, not the whole population.
- **"Harvestable" is about exposure, not use.** Mail or files encrypted to
  these keys can be recorded now and read later. Whether anyone actually
  encrypts to them isn't something public keys can show.
- **Keys on GitHub can be stale.** A weak key listed there may no longer be
  in use, but it's still published and accepted for that account.
- **No list, ever.** The keys are already public on GitHub, but small
  counts in a named group could be re-identified by refetching. That is why
  only totals are published, and per-user results never will be.
- **Signing keys aren't counted as at risk today.** Classical SSH and
  OpenPGP signing keys are quantum-vulnerable, but nothing recorded today
  can be forged retroactively, so they're reported, not alarmed on.

## What this does not prove

- **The census is a snapshot of one group.** See section 10 for its
  sample and limits.
- **One address at a time.** `btc` sees an address's own history; a key
  made public some other way (an old pay-to-public-key output, reuse across
  address types) isn't detected. The genesis address shows this: its key is
  famous, but the address itself has never been spent from.
- **Sites change.** A public site's verdict is true for the date in the
  header. That's why the crosscheck reruns weekly in CI.
- **Only Linux binaries are reproducible.** macOS and Windows builds are
  attested and signed, but nobody has rebuilt them independently yet.
- **Kani proofs hold only within their bounds.** `parse_server_response`
  is proven panic-free for every input up to 128 bytes; longer replies are
  covered only by fuzzing. `Reader` and `Writer` are proven on inputs and
  buffers up to 12 bytes (260 for the prefix-overflow case).
  `ClientHello::write` is proven only at fixed name lengths, group counts
  and buffer sizes: with any of those symbolic, CBMC needed over 10 GB and
  was stopped. Every other shape and buffer size is covered by tests and
  fuzzing, not by proof. Kani also checks for panics and the stated
  properties, not that a verdict is right.
- **Agreement with OpenSSL is not a proof of correctness.** It shows two
  independent implementations reach the same answer. The lab is the stronger
  check, because there the right answer is fixed in advance.
