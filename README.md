# cipherproof

Check whether your code, sites, keys and coins are ready for a cryptographic
break, whether that is a quantum computer, a new attack, or an old key that was
never rotated.

> **Status: early.** The foundation is in place. The checks below land one at
> a time, each with tests and fuzzing, before the first release.

| Command | Answers | Status |
|---|---|---|
| `cipherproof site example.com` | Is this site safe from "harvest now, decrypt later"? | works |
| `cipherproof btc <address>` | Is this Bitcoin address's public key exposed? | planned |
| `cipherproof keys` | Are my SSH and PGP keys still safe? | planned |
| `cipherproof scan .` | Which cryptography does my code use, and what needs to change? | planned |

## Try it

```console
$ cipherproof site cloudflare.com github.com irs.gov
cloudflare.com:443               ready               X25519MLKEM768
github.com:443                   quantum-vulnerable  x25519
irs.gov:443                      quantum-vulnerable  TLS 1.2 only
```

`site` needs no cryptography library. It offers key-exchange groups without
sending any key shares, so a TLS 1.3 server has to reply with a
HelloRetryRequest naming the group it wants. That one message shows whether
the server would protect today's traffic against a future quantum computer.

## Principles

- **Reads, never holds secrets.** cipherproof only looks at public keys and
  public data. It will never ask for a private key or a seed phrase.
- **Runs anywhere.** The core is `no_std` with no allocation and no `unsafe`
  code. It builds for servers, browsers and 32-bit microcontrollers.
- **Small and fast.** One static binary, no runtime, no telemetry.
- **Proven, not claimed.** Every parser is tested against hostile input, and
  every release will be reproducible and signed.

## Layout

| Crate | What it is |
|---|---|
| [`crates/core`](crates/core) | Parsers and verdicts. `no_std`, no I/O. |
| [`crates/cli`](crates/cli) | The `cipherproof` command. |

## Build

```sh
cargo build --release
./target/release/cipherproof help
```

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT) at your option.
