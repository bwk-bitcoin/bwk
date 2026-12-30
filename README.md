# Bitcoin Wallet Kit

**Experimental. Do not use in production or with real coins. API will break.**

bwk is a modular Rust workspace for building Bitcoin wallets: accounts that stay up
to date, transaction building, signing with hot keys and hardware wallets, and
Silent Payments. Each piece is its own crate, so a wallet takes only what it needs.

- Website: [bwk-bitcoin.com](https://bwk-bitcoin.com/bwk/), with an overview of the
  crates, the [blog](https://bwk-bitcoin.com/blog/) and the
  [security policy](https://bwk-bitcoin.com/security/).
- Support the work: [donate](https://bwk-bitcoin.com/donate/).
- Built on bwk: [Reckless](https://github.com/bwk-bitcoin/reckless), a desktop wallet
  for prototyping wallet features.

## Architecture

| Layer | Crates |
|---|---|
| Accounts | `bwk` (Electrum backend), `bwk-sp` (Silent Payments, BlindBit backend) |
| Chain, transactions, signing | `bwk-electrum`, `bwk-tx`, `bwk-sign`, `bwk-persist` |
| Foundations | `bwk-descriptor`, `bwk-keys`, `bwk-coin`, `bwk-address` |
| Standalone | `bwk-hwi` (hardware wallets), `bwk-qr`, `bwk-bbqr`, `bwk-camera` (QR codes), `bwk-p2p` |

`bwk` builds on `bwk-electrum`, `bwk-tx`, `bwk-sign` and `bwk-persist`. `bwk-sp`
builds on `bwk-tx`, `bwk-sign` and `bwk-address`, and scans with `secp256k1_spscan-
sys`. The standalone crates don't depend on an account: a wallet adds them for the
devices and networks it supports.

## Crates

| Crate | Purpose |
|---|---|
| [bwk](bwk/README.md) | Descriptor-based account on an Electrum backend |
| [bwk-sp](sp/README.md) | Silent Payments account (BIP-352, BlindBit backend), with descriptor-based subaccounts |
| [bwk-electrum](electrum/README.md) | Electrum client, scanner, scan stores, validated header chain, reconciler |
| [bwk-tx](tx/README.md) | Transaction building, coin selection, PSBT |
| [bwk-sign](sign/README.md) | Hot signer and signing manager |
| [bwk-hwi](hwi/README.md) | Hardware wallet transport and drivers, a fork of async-hwi without the async dependency |
| [bwk-descriptor](descriptor/README.md) | Descriptor construction and script derivation |
| [bwk-keys](keys/README.md) | Key derivation |
| [bwk-coin](coin/README.md) | Coin types shared by bwk-tx and bwk-electrum |
| [bwk-address](address/README.md) | BIP-321 `bitcoin:` URI parsing, with Silent Payments addresses, `no_std` |
| [bwk-persist](persist/) | Key-value persistence: in-memory, JSON and SQLite backends |
| [bwk-p2p](p2p/README.md) | Bitcoin P2P client |
| [bwk-qr](qr/README.md) | QR generation and scanning, animated BBQr series, BIP-377 messages |
| [bwk-bbqr](bbqr/README.md) | BBQr split and join of binary data |
| [bwk-deflate](deflate/README.md) | Raw deflate compressor and inflater (RFC 1951), no dependency |
| [bwk-camera](camera/README.md) | Camera capture for QR scanning on Linux, Windows and macOS |
| [secp256k1_spscan-sys](secp256k1_spscan-sys/) | Bindings to the secp256k1 fork used by the Silent Payments scan |
| [bwk-backoff](backoff/README.md) | Exponential backoff |
| [bwk-error](error/README.md) | In-house error derive |
| [bwk-utils](utils/README.md) | Shared utilities and test helpers |
| [bwk-hwi-cli](hwi/cli/README.md) | Command-line tool for bwk-hwi |
| [bwk-mitm](mitm/README.md) | Counting proxy for the Electrum protocol: calls, bandwidth, round-trips |

## Build

```bash
cargo build --release
scripts/ci-checks.sh tests
scripts/ci-checks.sh clippy
```

MSRV: 1.88

## Security

Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## Contributing

Contributions written with an LLM follow the [AI policy](AI_POLICY.md): you write
and understand what you send.

## License

MIT, see [LICENSE](LICENSE).
