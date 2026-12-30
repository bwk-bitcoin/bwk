# bwk

**Experimental. Do not use in production or with real coins. API will break.**

Descriptor-based Bitcoin wallet account using Electrum for chain data.

High-level account orchestrator that ties together UTXO tracking, address
generation, transaction history, and labels. Handles background sync with
Electrum server and emits notifications on state changes.

**Scope:** Account lifecycle, pairing an `ElectrumScanner` with a `HeaderStore`
and reconciling them, attaching signing managers, change address management.
The stores and the sync thread live in bwk-electrum. Does NOT handle signing
itself (use bwk-sign) or transaction construction (use bwk-tx).

## Usage

```rust
use bwk::{
    account::Account,
    bwk_descriptor::descriptor::ScriptType,
    bwk_electrum::notification::{Notification, TxListenerNotif},
    config::Config,
    miniscript::bitcoin::{bip32::ChildNumber, Network},
    persist::PersistenceKind,
};

// An account derived from `mnemonic`, persisted as JSON under
// `data_dir/.bwk/my_account`. `ScriptType::Descriptor` takes a descriptor
// instead, and then no mnemonic is needed.
let mut config = Config::new(
    Some(mnemonic),
    "my_account".to_string(),
    Network::Regtest,
    ScriptType::Segwit(ChildNumber::from_hardened_idx(0).unwrap()),
    data_dir,
    ".bwk".to_string(),
    Some(PersistenceKind::Json),
)
.expect("a Segwit account needs a mnemonic");
config.set_electrum_url("127.0.0.1".to_string());
config.set_electrum_port("50001".to_string());

// Opening with an endpoint configured connects and starts syncing;
// `stop_electrum` / `start_electrum` idle and resume it afterwards.
let mut account: Account = Account::try_new(config).expect("failed to open account");

// Take the notification receiver (only the first call returns it).
let receiver = account.receiver().expect("receiver");

for notification in receiver {
    match notification {
        Notification::CoinUpdate => {
            let state = account.spendable_coins();
            println!("confirmed balance: {}", state.confirmed_balance);
        }
        // A dropped connection is not retried: restart it or give up.
        Notification::Electrum(TxListenerNotif::Disconnected) => account.start_electrum(),
        Notification::Electrum(TxListenerNotif::Stopped) => break,
        _ => {}
    }
}
```

An `ssl://` endpoint is verified against the system trust store by default.
Passing `bwk_electrum::raw_client::CertificateCheck::DangerAcceptInvalid` to
`config.scanner.set_certificate_check()` drops that check entirely: the chain
of trust, the expiry and the hostname are all skipped, so any party on the
network path can impersonate the server. It is what a self-signed or onion
server needs, and it is unsafe against anything else. The account hands the
same policy to its scanner connection and to both of the header store's
connections. Pointing the config at another endpoint puts the check back, so
the choice is made once per server.

## Caller-owned persistence

`Account::try_with_backend_factory(config, factory, config_store, header_store)`
opens all wallet stores through a `bwk_electrum::persistence::BackendFactory`.
It also opens owned headers there, unless given a shared `HeaderStore`. The
existing constructors use the same factory if it is set on the runtime config.
Without a factory they retain the configured JSON/SQLite/no-op behavior.

Factory requests carry `BackendIdentity { account, network, kind }`, not native
paths. `Wallet` and `Headers` are separate scopes. Backends still receive logical
store names and byte rows through `PersistenceBackend`; typed stores use the
existing `RamStore` layer. The caller owns identity separation, authorization,
version checks, blob layout and storage limits. Account names used as identities
must remain stable, or the caller must map them to its stable IDs.

Runtime config clones retain the factory. Serialization skips it: reattach it
after loading metadata using the constructor above. The config callback remains
independent of wallet rows. Neither the factory nor these APIs provide a sandbox.

`Account::try_persist` reports wallet, header and config callback failures instead
of just logging them. Stop account work first: scanner flush joins stopped
listeners and recovers their statuses through the supplied backend, but a flush
is not backend destruction or permission to delete storage. RAM stores retain
failed dirty writes for retry. Background/best-effort APIs still log failures.

## Architecture

`Account` owns two independent halves and reconciles them. The scanner records
what the server reports; the header store validates the chain and fetches
inclusion proofs. Neither knows about the other, and only the reconcile pass
touches both. Three Electrum connections in total: one for the scanner, two for
the header store, because `Client::listen_headers` and `Client::listen_txs`
each consume the `Client`, so a connection hosts exactly one typed listener.

Setting `config.scanner.header_scanner` to `false` opts the account out of the
header store and the reconcile pass, leaving the scanner connection only. The
server is then trusted: a height it reports is confirmed in the block whose
header the scanner fetches on its own connection, which also gives the
confirmation time, and the coin reads `Confirmed` without any merkle proof. On
by default.

```
Electrum server              Electrum server          Electrum server
     │  (scanner conn)            │  (header conn)         │  (merkle conn)
     ▼                            ▼                        ▼
listen_txs() thread          HeaderStore worker       merkle client
     │  ◄──► AddressStore         │                        │
     ▼                            ▼                        ▼
CoinStore.handle_history_    validated header chain   MerkleProof
  response()                      │                        │
CoinStore.handle_txs_             └────────────────────────┘
  response()                                  │
CoinStore.record_reported_                    │
  heights()                                   │
     │                                        │
     ▼                                        ▼
TxStore (raw txs + metadata)  ◄──── Account reconcile thread
     │                                (promote, verify, stamp times)
     ▼
CoinStore.generate() ──► coins cache + address statuses
     │
     ▼
Notification::CoinReceived / CoinSpent / CoinUpdate ──► Account consumer
```

## Store Relationships

- `TxStore`: Source of truth for transactions. Persisted to JSON.
- `CoinStore`: Generated cache from TxStore. Tracks UTXOs and their status
  (Unconfirmed/ConfirmedUnverified/Confirmed/Spent). A confirmed coin follows
  the inclusion lifecycle Unconfirmed -> ConfirmedUnverified (server reports a
  height, its header is known) -> Verified (a merkle proof checks against that
  header). A CTA pass that mutates tx state emits `Notification::HeaderStoreUpdated`;
  a failed merkle proof or a header store that fails its own validation emits
  `Notification::ValidationFailed`. Each `generate()` notifies
  `Notification::CoinReceived` and `Notification::CoinSpent` for the coins it
  adds or spends, named by the scanner's account, then `Notification::CoinUpdate`.
  The coins already stored when the scanner opens are the baseline: that first
  `generate()` only notifies `Notification::CoinUpdate`.
- `AddressStore`: Tracks generated addresses (recv/change tips + look_ahead).
  Notifies Electrum thread when new addresses need watching.
- `LabelStore`: User labels keyed by OutPoint or Txid.
- `HeaderStore`: Shared validated chain-header store used to verify merkle
  proofs and track reorgs across accounts.

Stores wrap the typed `bwk-persist::storage::Store` abstraction. Serialization lives in
store-local encode/decode helpers; file or database layout details live in
`PersistenceBackend` implementations.

## Address Generation

`recv_generated_tip` / `change_generated_tip` track last user-requested index,
`None` while no address of the keychain is generated.
`recv_watch_tip` / `change_watch_tip` = generated_tip + look_ahead + 1, or
look_ahead while nothing is generated.

Electrum subscribes to all SPKs below watch_tip. When a coin is received at
index N, if N >= generated_tip, the tip advances and new addresses get watched.

## Change Output Derivation

`ChangeRecipientProvider` implements `RecipientProvider` for TxBuilder.
Uses `ChangeTipUpdater` to increment change_generated_tip on each
`create_script()` call. The index is stored in a `Cell` so `psbt_output_info()`
can return correct BIP32 derivation path.

## Signing

An account does not sign, it routes. `attach_signing_manager(name, manager)`
takes any `bwk_sign::manager::SigningManager` under a caller-chosen name and
starts a thread forwarding that manager's answers into the account's
notification channel. `detach_signing_manager(name)` stops that thread and
drops the manager, and `signing_manager_names()` lists what is attached. A
config carrying a mnemonic gets a hot manager attached at construction, under
the name `hot`.

`signers()` returns every signer cached across every attached manager and
`signer(id)` one of them. `refresh_signers()` asks each manager for a fresh
roster, and `set_signer_polling(enabled)` turns device discovery on and off on
all of them at once.

`init_signer`, `signer_info`, `signer_xpub`, `is_descriptor_registered`,
`register_descriptor`, `sign` and `signer_raw` each take a `SignerId`, resolve
which manager owns it and return the `RequestId` that manager minted. An
unknown id, or a signer that is not ready, is refused before any manager is
touched. None of them blocks or returns a result: the answer comes back as a
notification.

Those answers arrive as `Notification::Signer(SignerNotification)`: a manager
attached or detached, the account-wide signer list, the result of each request
tagged with its `RequestId` and `SignerId`, and errors no request asked for.

## MuSig2

Under the `musig` feature an account can watch a MuSig2 descriptor (BIP-390).
`Config::new_from_descriptor(None, ...)` builds a watch-only config from the
descriptor text, `musig()` keys included; `is_descriptor_valid` accepts the same
texts. `Account::descriptor()` returns it, its `Display` is the standard text.

A spend runs as follows:

1. Build the PSBT with `tx_builder()` as for any account.
2. `spend_leaves(&outpoints)` lists the spend paths: the key path first, then
   each leaf in depth-first order, with its signers' fingerprints, how many of its
   keys must sign, its `older()` / `after()` timelocks, whether those are met at the
   current tip for the given coins, and its witness weight. A leaf hash depends on
   the derivation index, so it is computed at the first coin's derivation.
3. `restrict_spend_path(&mut psbt, path)` keeps only that path in every input of
   the account, before round 1: an m-of-n path is one leaf (one subset of m
   cosigners), and each cosigner then answers for that leaf only. The leaf is
   matched by its position in the tree, so it is the same leaf in every input.
4. Each cosigner signs once per round: the first call adds its nonces, the
   second its partial signatures. `musig_status(&psbt)` tells the round reached
   and what each cosigner contributed.
5. `finalize(&mut psbt)` aggregates the partial signatures
   (`aggregate_musig`), runs the miniscript finalizer and extracts the
   transaction. Without `musig` it only finalizes and extracts.

Steps 2 and 3 read the coins from the scanner and the tip from its header chain.
A consumer tracking the account's coins from another blockchain source passes
them itself: `spend_leaves_for(&coins, tip)` and
`restrict_spend_path_for(&mut psbt, path, &coins)` do the same on the given
`Coin`s, of which only the derivation and height are read, and the given tip.

A descriptor that is not a `tr()` lists one `SpendPath::Policy(position)` per path of
its policy (`bwk_descriptor::spend::policy::paths`), e.g. the primary and the recovery
paths of a Liana `wsh()`. Restricting to one writes its timelocks in the transaction and
leaves the script and the key origins whole. A policy that is not a list of key
thresholds with timelocks in blocks keeps a single `SpendPath::KeyPath` entry whose
`threshold` is `None`: restricting to it changes nothing.

## Features

All off by default. `logger` installs `env_logger` as the global logger; leave
it off if the consumer installs its own. `sp` adds the silent-payments
notification variants `bwk-sp` needs, `hwi` adds hardware wallet signers,
`sqlite` selects the SQLite persistence backend, `musig` the MuSig2 wallets
above, and `test` exposes the test-only constructors the integration tests reach
for.
