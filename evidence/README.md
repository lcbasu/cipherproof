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

## What this does not prove

- **Sites change.** A public site's verdict is true for the date in the
  header. That's why the crosscheck reruns weekly in CI.
- **Only the parser has edge-case tests so far.** Fuzzing and Kani proofs
  for it come next, with their own evidence here.
- **Agreement with OpenSSL is not a proof of correctness.** It shows two
  independent implementations reach the same answer. The lab is the stronger
  check, because there the right answer is fixed in advance.
