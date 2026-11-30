Three checks, one small binary:

- `cipherproof site <host>`: does the server negotiate post-quantum key exchange?
- `cipherproof btc <address>`: is this Bitcoin address's public key exposed? It takes an address only, never a key or seed.
- `cipherproof keys`: are your SSH and OpenPGP public keys still safe? Weak keys and harvestable encryption keys fail the check. It reads public keys only and refuses private ones.

What backs that up is in [evidence/](https://github.com/lcbasu/cipherproof/tree/{{TAG}}/evidence): local lab servers, crosschecks against OpenSSL, block explorers, ssh-keygen and gpg, fuzzing, and bounded Kani proofs for the TLS parser.

Every binary below was built by this repository's public
[release workflow](https://github.com/lcbasu/cipherproof/actions/workflows/release.yml),
not on anyone's laptop. Linux builds are static and reproducible: CI rebuilt
the x86_64 binary on a second runner, in a different directory, and got the
same bytes before anything was published.

## Verify before you run it

```sh
# 1. GitHub build provenance (Sigstore): which repo, workflow and commit built it
gh attestation verify cipherproof-{{TAG}}-<target>.tar.gz --repo lcbasu/cipherproof

# 2. The checksum file is signed with a keyless Sigstore signature
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/lcbasu/cipherproof/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 3. Your download matches the signed checksum
sha256sum --check --ignore-missing SHA256SUMS
```

## Targets

| Platform | File |
|---|---|
| Linux x86_64 (static) | `cipherproof-{{TAG}}-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static) | `cipherproof-{{TAG}}-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple silicon | `cipherproof-{{TAG}}-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `cipherproof-{{TAG}}-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `cipherproof-{{TAG}}-x86_64-pc-windows-msvc.zip` |
| Windows ARM64 | `cipherproof-{{TAG}}-aarch64-pc-windows-msvc.zip` |

macOS binaries are not notarized yet. After verifying, clear the quarantine
flag with `xattr -d com.apple.quarantine cipherproof`.
