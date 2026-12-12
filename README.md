# Limvault Recover

Open-source recovery tool for Limvault vaults.

A Limvault vault key is never kept whole anywhere. When a vault is created you get a **recovery package**: one file that holds
the three key shares of the vault, each encrypted. This program opens that file with your **recovery phrase** (24 words) and
the **password** you set, puts the shares back together on your own computer and gives you what the vault holds: the
addresses, the private keys, or a signature over a hash. It needs no account, no website and no network.

It only reads. It does not open any connection and does not write any file.

## Use

You need three things: the program, your package file and your recovery phrase and password. Use a computer that is offline
and that you trust.

The phrase and the password come on standard input, never on the command line (the command line stays in shell history and
in process lists). First line: the phrase. Second line: the password.

```sh
# the vault key and the addresses of indexes 0 and 1 (EVM and TRON)
printf '%s\n%s\n' "$PHRASE" "$PASSWORD" | recover info vault.lvp --index 0 --index 1

# the private key of address 0 (printed only with --show-secret)
printf '%s\n%s\n' "$PHRASE" "$PASSWORD" | recover key vault.lvp --index 0 --show-secret

# one signature over a 32-byte hash, made from the three shares in this process
printf '%s\n%s\n' "$PHRASE" "$PASSWORD" | recover sign vault.lvp --index 0 --hash <64 hex characters>
```

`--index vault` stands for the vault key itself. Addresses are numbered from 0; if you do not know how many were used, look
at consecutive indexes until twenty empty ones in a row.

Opening a package hashes the password with Argon2id, which takes about a quarter of a gigabyte of memory and about a second.
That is on purpose.

## Build

```sh
cargo build --release --locked
# the program is at target/release/recover
```

Releases are built by GitHub Actions from a tagged commit and published with `SHA256SUMS`. Check the sum before you run
anything you downloaded. Building from source with `--locked` uses the exact dependency versions in `Cargo.lock`.

## Test

```sh
cargo test --locked
```

`recover/tests/vector/` holds a real package of a vault that never held money, with its (public, test-only) recovery phrase
and password, and the output the program must print for it. **Never send money to any address derived from those test
secrets.**

## What is in here

- `recover/`: the program and its library.
- `mpc/`: the code shared with the Limvault apps: the wrapper around the DKLs23 threshold signing library, the wrapping of
  shares for the recovery keys (X25519 together with ML-KEM-768), and the address of a key.

## Status

Pre-release. No independent audit of this code or of the `dkls23` library has been done yet. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
