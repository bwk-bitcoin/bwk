# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with
code in this repository.

## Project Overview

Bitcoin Wallet Kit (bwk) - a modular Rust workspace providing components for
building Bitcoin wallets. Experimental, API unstable.

See [CODE_GUIDELINES.md](CODE_GUIDELINES.md) for code style rules.

## Build Commands

```bash
# Build release
cargo build --release

# Run all tests
scripts/ci-checks.sh tests

# Run tests with output
scripts/ci-checks.sh tests

# Single test
cargo test --features test,sqlite <test_name>

# Lint
scripts/ci-checks.sh clippy
cargo fmt -- --check
```

MSRV: 1.88

**Before committing:** Ensure CI will pass by running clippy, fmt check, and
tests locally. Commit messages must be single-line and follow existing style
(e.g., `crate: short description`).

## Workspace Crates

```
+-----------------+-------------------------------------------------------------+
| Crate           | Purpose                                                     |
+-----------------+-------------------------------------------------------------+
| bwk             | Main library - Account orchestrator for descriptor-based    |
|                 | wallets (Electrum backend)                                  |
| bwk-sp          | Silent Payments account orchestrator (BIP352, Blindbit)     |
| bwk-tx          | Transaction building, coin selection, fee estimation, PSBT  |
| bwk-psbt        | Native PSBTv2 (BIP370), silent-payment fields (BIP375/376), |
|                 | MuSig2 fields (BIP373), nonce cache session field, P2MR and |
|                 | SHRINCS fields with the P2MR sighash (hashcover)            |
| bwk-musig       | MuSig2 (BIP-327) key aggregation, nonces, partial           |
|                 | signatures; no_std backend trait                            |
| bwk-electrum    | Electrum protocol client (TCP/SSL), ElectrumScanner, and    |
|                 | the scan stores, the header chain and the reconcile pass    |
| bwk-sign        | Signers and signing managers: hot, hardware, remote         |
| bwk-descriptor  | Miniscript and sp() descriptor handling, SpkDerivator       |
| bwk-bup         | Bitcoin user policy: role-tagged Taproot multipath          |
|                 | descriptors, compile and read back (BIP draft)              |
| bwk-keys        | Key derivation utilities (OXpriv, OXpub, KeyDerivator),     |
|                 | MusigKey (BIP-390)                                          |
| bwk-p2p         | Bitcoin P2P network client, DNS seed resolution             |
| bwk-coin        | Coin domain types shared by bwk-tx and bwk-electrum         |
| bwk-persist     | KV persistence: Store, RamStore, JSON/SQLite backends       |
| bwk-hwi         | Hardware wallet transport and device drivers                |
| bwk-error       | In-house derive for error impls, reached as `thiserror`     |
| bwk-bbqr        | BBQR split and join: hex, base32 and zlib encodings         |
| bwk-deflate     | Raw deflate (RFC 1951) compressor and inflater              |
| bwk-qr          | QR generation, scanning, BBQR framing, BIP-377 messages     |
| bwk-camera      | Camera capture for QR scanning (Linux, Windows, macOS)      |
| bwk-address     | BIP-321 `bitcoin:` URI parsing, with silent payment         |
|                 | addresses; no_std core                                      |
| bwk-backoff     | Exponential backoff utility                                 |
| bwk-utils       | Test helpers (behind `test` feature)                        |
+-----------------+-------------------------------------------------------------+
```

See crate READMEs for usage examples:
- [bwk/README.md](bwk/README.md): Account, stores, address generation
- [sign/README.md](sign/README.md): SigningManager trait, HotManager, Signer trait
- [descriptor/README.md](descriptor/README.md): SpkDerivator, descriptor helpers
- [electrum/README.md](electrum/README.md): Electrum client modes
- [coin/README.md](coin/README.md): coin domain types
- [error/README.md](error/README.md): the in-house error derive

## Architecture

### Standard Wallet (`bwk`)
```
Account (bwk/src/account.rs)
├── ElectrumScanner (bwk-electrum, records what the server reports)
│   ├── CoinStore (UTXOs, derives addresses via SpkDerivator, and owns
│   │   the TxStore holding the raw txs and their inclusion state)
│   ├── LabelStore (user labels)
│   └── listener thread (its own Electrum connection)
├── HeaderFollower (holds the HeaderStore: validated header chain, two
│   Electrum connections of its own, one for the header worker and one
│   for the merkle-proof client, and keeps it on the scanner's endpoint)
├── signing managers attached by name (a hot one when the config carries a
│   mnemonic), each with a thread pumping its answers into the notification
│   channel
└── Reconciler (bwk-electrum, its own thread: promotes what the scanner
    recorded against the header chain, verifies proofs)
```

The scanner and the header validator are independent and never talk to each
other: the scanner has no header store and never sees a merkle request or
response, and the validator never touches the coin stores. The `Reconciler`
pairs them, promoting `ConfirmedUnverified` to `Verified` and stamping
confirmation times through `ElectrumScanner::coin_store`.

`ScannerConfig::header_scanner` (on by default) opts an account out of both:
no `HeaderFollower` and no `Reconciler`. The scanner's listener then fetches
the header of each reported height on its own connection, promotes the claim
to `ConfirmedUnverified` in that block with its time, and the coin store reads
it as `Confirmed`/`Verified`. Nothing ever writes `Verified` in that mode.

### Silent Payments Wallet (`bwk-sp`)
```
Account (sp/src/account/mod.rs)
├── SpReceiver - SP key management and scan matching
├── Blindbit transport - blockchain data via Blindbit oracle
├── SpCoinStore, SpTxStore, ScanState (bwk-sp's own)
├── LabelStore (from bwk-electrum)
├── SP scanner thread (background block scanning)
├── ElectrumScanner per sub-account descriptor (bwk-electrum)
├── HeaderStore (validated header chain, shared by every scanner)
├── Reconciler per scanner (promotes its scan against the header chain)
└── signing managers attached by name (a hot one for the sub-account
    descriptors when the config carries a mnemonic)
```

`bwk_sp::Config::header_scanner` (on by default) applies the same opt-out to
every sub-account: no `HeaderStore` and no `Reconciler`. The silent-payment
scan reads its block times from that store, so its txs then carry none.

### Transaction Building (`bwk-tx`)
```
TxBuilder
├── RecipientProvider trait - outputs (Recipient, SpRecipient, change providers)
├── CoinSource trait - input selection
├── coin_selection module - weighted random selection algorithm
└── TxTemplate -> Psbt via generate(), PsbtV2 via generate_v2()
```

Key traits:
- `RecipientProvider`: Defines transaction outputs (address, amount, PSBT
  metadata)
- `CoinSource`: Provides spendable coins for selection
- `ChangeTip`: Manages change address index progression
- `Signer`: Signs PSBTs (implemented by HotSigner)

### Notification Pattern

Both Account types use `mpsc::channel<Notification>` for async events
(connection status, new coins, scan progress, and the answers of every
attached signing manager under `Notification::Signer`). Call
`account.receiver()` to take the receiver.

## Features

`bwk` gates optional behaviour behind cargo features, all off by default:
- `logger`: installs `env_logger` as the global logger. Off by default so a
  consumer with its own logger does not pull env_logger and its
  timestamp/colour stack.
- `sp`: silent-payments notification variants, used by `bwk-sp`.
- `hwi`: hardware wallet signers.
- `sqlite`: the SQLite persistence backend.
- `no-checkpoint`: lets a mainnet header store open without a checkpoint (its
  anchor then rests on proof of work alone); without it, opening one is an
  error.
- `musig`: MuSig2 wallets: `WalletKey` becomes `MusigKey`, BIP-373 fields, hot
  signer rounds, Ledger MuSig2 yields; forwarded by bwk-keys, bwk-psbt,
  bwk-descriptor, bwk-sign, bwk-hwi.
- `hashcover` (bwk-keys, bwk-descriptor, bwk-psbt, bwk-sign, bwk-coin, bwk-tx,
  bwk-bup, bwk-electrum and bwk, implies `musig`): SHRINCS key seeds derived from the BIP-39 seed by
  HMAC-SHA512 alone, never through secp256k1, and the `ShrincsBackend` trait the
  SHRINCS scheme plugs in through; `mr()` descriptors, their SHRINCS keys read
  from a key table (miniscript's `ShrincsKeyResolver`), a missing key being an
  error; the P2MR and SHRINCS PSBT fields; the coordinator's SHRINCS key table
  (issuance, refill, pruning) and hot issuance; the `bdk_shrincs` backend; hot
  signer P2MR signing (secp256k1, MuSig2 and stateless SHRINCS leaves) and the
  P2MR finalizer; `mr()` inputs weighed per spend variant and change outputs in
  bwk-tx (`MrInputs`, `ChangeRecipientProvider::shrincs_keys`); `mr()` scans in
  bwk-electrum, which watch and reveal an address only once the key table holds
  its keys and report the addresses a confirmed spend used up; `mr()` policies in
  bwk-bup, with the backup paths the caller passes (the Reckless multisigner
  scheme deriving them lives outside bwk); `mr()` accounts in bwk (see
  bwk/README.md).
- `test`: see below.

## Testing

Integration tests require the `test` feature flag which enables:
- `bwk-electrum/test`: Test-only store constructors and accessors (synthetic
  header chains, tx-entry and validation-state setters)
- `bwk-utils/test`: Test helpers (funding_tx, corepc_node utilities, the
  shared regtest harness in `utils/src/test/regtest.rs`, and the mock remote
  signing manager in `utils/src/mock_manager.rs`)
- `bwk-sign/test`: Test signer constructors
- `bwk-tx/test`: TxBuilder test methods (fund_with_bitcoind, mark_tx_mined)
- `bwk-persist/test`: Test-only accessors on the backends (on-disk paths)
- `logger`: env_logger as the global logger, so tests get log output

Tests in `bwk/src/account.rs` and `electrum/tests/` use `electrsd` for regtest
Electrum integration, all through `bwk_utils::test::regtest`. Tests in
`sp/tests/` use `blindbitd` for regtest Blindbit integration.

The `hashcover` regtest tests (`cargo test -p bwk --features test,hashcover`)
broadcast and mine P2MR spends, so they run against the hashcover fork of
Bitcoin Core, whose regtest enforces P2MR and `OP_CHECKSHRINCS*` from height 1;
they panic when `HASHCOVER_BITCOIND` is unset. Build it once:

```bash
git clone -b p2mr-checkshrincs https://github.com/bitcoin-hashcover/bitcoin ~/bitcoin-hashcover
cd ~/bitcoin-hashcover
cmake -B build -DBUILD_GUI=OFF -DENABLE_WALLET=ON -DENABLE_IPC=OFF -DBUILD_TESTS=OFF \
  -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF
cmake --build build -j"$(nproc)" --target bitcoind
export HASHCOVER_BITCOIND=~/bitcoin-hashcover/build/bin/bitcoind
```

The node wallet funds the tests, hence `ENABLE_WALLET`.

## External Dependencies

- `spdk-core`, `spdk-wallet`, `backend-blindbit-v1`: optional comparison
  benchmark dependencies only (`bwk-sp/bench-spdk`)
- `bip377`: BIP-377 QR signing protocol codec, a path dependency on
  `../bip377-shrincs` (its `shrincs` branch, the SHRINCS messages) until it is
  published, used by bwk-qr, bwk-sign (`musig`) and bwk-sp's tests
- `nokhwa`: camera capture (V4L2, Media Foundation, AVFoundation), used by
  bwk-camera, which drives AVFoundation itself through `nokhwa-bindings-macos`
- `miniscript`: Descriptor parsing and script generation. The hashcover fork
  (`mr()`, `shrincs()`, `multi_shrincs()`), a path dependency on `../rust-miniscript`
  until it is published
- `bdk_shrincs`: SHRINCS signatures (bwk-keys `hashcover`), pinned; the
  scheme is a draft and the crate unaudited
- `bitcoin`: Bitcoin primitives (v0.32)
