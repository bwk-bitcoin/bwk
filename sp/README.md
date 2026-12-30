# bwk-sp

**Experimental. Do not use in production or with real coins. API will break.**

Silent Payments (BIP352) account using Blindbit backend for chain data.

High-level account orchestrator for Silent Payment wallets. Handles UTXO
scanning, coin management, and transaction history. Uses Blindbit oracle for
efficient SP-specific blockchain queries.

**Scope:** SP account lifecycle, stores (coins/txs/labels/scan state), background
scanner thread, SP address generation. Does NOT handle standard descriptor
wallets (use bwk) or direct Electrum queries (use bwk-electrum).

## Usage

```rust
use bwk_sp::{
    account::{config::Config, Account, ScanMode},
    bwk::bwk_electrum::notification::Notification,
};
use bitcoin::Network;

// Create account from SP keys
let config = Config::new(sp_receiver, Network::Signet)
    .blindbit_url("https://blindbit.example.com")
    .data_dir(data_path);
let mut account = Account::new(config)?;

// Take notification receiver
let receiver = account.receiver().unwrap();

// Start background scanning
account.start_scan(ScanMode::Continuous, None);

// Handle notifications
loop {
    match receiver.recv() {
        Ok(Notification::NewCoin(coin)) => {
            println!("Found coin: {} sats", coin.value);
        }
        Ok(Notification::ScanProgress { height, tip }) => {
            println!("Scanned {}/{}", height, tip);
        }
        _ => {}
    }
}
```

## Caller-owned persistence

`Account::with_backend_factory(config, factory, config_store, header_store,
scan_runtime)` accepts the same `bwk_electrum::persistence::BackendFactory` as bwk.
It overrides native persistence for SP coins, txs, labels, scan state and block
hashes, every BIP32 sub-account, and owned headers. A supplied shared header store
is used directly. Factory/read/decode failures propagate without a filesystem or
no-op fallback.

Requests contain logical account/network identities and a typed scope. SP rows
use `SilentPayment`, sub-accounts use `SubAccount(index)` with the scanner name
`{account_name}-sub-{index}`, and headers use `Headers` with the parent name.
The caller maps these identities to its own storage and enforces authorization,
version checks and size limits. No native path reaches the factory.

Use `create_sub_account(SubAccountConfig)` to open and remember new descriptors
through the retained factory. `add_sub_account` remains the low-level API for an
already-open scanner; its caller owns metadata and reopen. Do not mix unmanaged
scanners with `create_sub_account`. A failed config save after creation leaves
the new descriptor in memory; retry `try_persist`, not creation.

Cloned runtime configs retain the factory. Serialized metadata omits it, so pass
it again when reopening deserialized configs. `try_persist` returns store and
config callback errors and includes sub-accounts. Stop workers first; flushing
is not destruction or a deletion barrier. Best-effort/background APIs still log
errors. This enables a whole-file adapter, but does not implement host storage
authorization, file-size limits or sandbox isolation itself.

## Sub-account coin events

The BIP32 sub-accounts report on the account's notification channel. A coin
arriving on or spent from one of them comes as
`Notification::Sp(SpNotification::SubAccountCoinReceived { origin, .. })` /
`SubAccountCoinSpent { origin, .. }`, where `origin` is the `CoinOrigin` (index
and kind) of the sub-account: each scanner carries its own, so no lookup on the
account is needed.

## Confirmation times

A tx the scan records before the header store has its block carries no
timestamp yet. The account stamps it as soon as the header chain moves, and
sends `Notification::PaymentHistoryUpdated` when a restamp changed something.
`Account::restamp_missing_timestamps()` runs the same pass on demand, local
only. Without a header scanner there is no block time to stamp with.

## Verification

What the Blindbit server reports is a claim. With a header scanner (the default)
it only counts once an Electrum server and the validated header chain prove it:

- an output is proven when its transaction is in the block Blindbit says and
  holds the amount and script it says. Until then the coin is unverified: it is
  counted in `CoinState::unverified_balance` alone and not offered for selection.
  `Account::balances()` gives the confirmed, unverified and unconfirmed totals
  with the sub-accounts, `Account::spendable_balance()` what can be spent now.
  A coin the chain refutes is never spendable;
- a spend is proven when the history of the coin's script holds a mined
  transaction spending it. Until then the coin is not spendable. When nothing
  spends it, it is spendable again.

A refused report comes as `Notification::ValidationFailed`. An account without an
Electrum endpoint can prove nothing, so its scanned coins stay unverified.
`Config::header_scanner = false` turns verification off and trusts the Blindbit
server.

The Electrum server learns the scripts and transactions it is asked about, and so
which silent payment outputs belong to the account.

A scan ends at the tip of the validated header chain when Blindbit reports a
higher one, after waiting up to 30 seconds for the next header.

An output or a spend the Blindbit server hides is not detected.

## Architecture

```
Blindbit oracle
     │
     ▼
Scanner thread ──► SpCoinStore (UTXOs from SP scanning)
     │                  ▲
     │                  │ proves the reports
     │             Verifier ◄── Electrum server, HeaderStore
     ▼
SpTxStore (transaction history)
     │
     ▼
Notification ──► Account consumer
```

## Stores

- `SpCoinStore`: Detected SP outputs with spend status. Our own broadcast's SP
  outputs are recorded at once as unconfirmed coins, spendable and counted in the
  unconfirmed balance, until a scan reports them in a block
- `SpTxStore`: Transaction history (direction and amount derived by the aggregator)
- `bwk_electrum::label_store::LabelStore`: User labels for coins and transactions (shared with bwk)
- `ScanState`: Scan progress and checkpoint management

Use `Account::try_update_coin_label` and `try_update_tx_label` to update and save
labels with error reporting. Empty labels delete the entry. Store and flush
failures return `AccountError::Persist`. With RAM stores, failed writes leave
the edited value or deletion in memory; retry the same update after restoring
storage access. The existing `update_*_label` methods only log failures.

## Packaging

`bwk-sp` depends on `secp256k1_spscan-sys`, whose C sources live in the
`secp256k1_spscan-sys/depend/secp256k1` git submodule. The build script
initializes the submodule automatically for git checkouts when those files are
missing.

Before publishing `bwk-sp`, run:

```bash
cargo package -p bwk-sp
```

Cargo builds the package from the generated tarball, so this verifies that the
submodule contents needed by `secp256k1_spscan-sys` are included in the package.
It also catches crates.io packaging blockers. For example, git-only benchmark
dependencies such as `bench-spdk` must be removed, moved out of the published
crate, or replaced with versioned crates before publishing.

## Benchmarking

The `sp_sync_bench` binary measures SP sync throughput by driving the scanner
directly against a Blindbit oracle (in-RAM, no persistence). It lives behind the
`bench` feature (which pulls in `plotters` for the `plot` subcommand), so pass
`--features bench` when building or running it. Only `--url` is required:

```bash
cargo run --release -p bwk-sp --features bench --bin sp_sync_bench -- --url http://localhost:8000
```

The URL can also come from `BWK_SP_BLINDBIT_URL`. Other options default to
mainnet, the network birthday, the chain tip, and a 600 sat dust limit
(`--dust-limit 0` disables it). `--dust-limit` also accepts a comma-separated
list of values, running one full bench (and saving one file) per value, e.g.
`--dust-limit 0,300,600`. The requested network must match the one the oracle
serves, or the bench errors out. Run with `--help` for the full flag list.

Every run auto-saves its per-block data (height, tweaks, filter bytes) as JSON
into the `bench_data/` directory (gitignored), under a unique filename per run
derived from the run config plus a timestamp. Existing files are never
overwritten. Each file also records the run timing (elapsed / fetch / process
seconds) and best-effort host info (CPU model, cores, RAM).

The `plot` subcommand overlaps every run stored in `bench_data/` into a single
PNG, plotting tweaks per block against block height. The curves are smoothed
into a trend (moving average over `--smooth <PERCENT>` of the x range, default
10, 0 disables). It writes to `bench_data/graph.png` by default, override with
`--out`:

```bash
cargo run --release -p bwk-sp --features bench --bin sp_sync_bench -- plot
cargo run --release -p bwk-sp --features bench --bin sp_sync_bench -- plot --out graph.png --smooth 10
```

The `clean` subcommand removes the `bench_data/` directory (every saved run and
any rendered graph):

```bash
cargo run --release -p bwk-sp --features bench --bin sp_sync_bench -- clean
```
