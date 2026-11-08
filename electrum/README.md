# bwk-electrum

**Experimental. Do not use in production or with real coins. API will break.**

Electrum protocol client with TCP/SSL support, plus the scanner built on it.

Implements the Electrum JSON-RPC protocol for querying blockchain data. Provides
both a threaded async listener (for wallet sync) and sync methods (for one-off
queries). Handles request batching and connection management.

`ElectrumScanner` sits on top: it watches a descriptor against a server and
holds what the server reported (coins, transactions, addresses, labels). It is
usable on its own, with no wallet and no header validation, and it never reads
a header, verifies an inclusion proof or promotes a claim. `HeaderStore` is the
independent half: it opens two connections of its own, one for the worker that
maintains the validated chain and one for the client that fetches merkle
proofs. Two, because `Client::listen_headers` and `Client::listen_txs` each
consume the `Client`, so a connection hosts exactly one typed listener.

`Reconciler` is the pass between the two halves, one per scanner and on its own
thread: it promotes what the scanner recorded against the validated chain and
fetches the proofs it needs through the store. `HeaderFollower` is the other
side of that pairing, keeping a wallet's header store pointed at the endpoint
its scanners watch. Wiring them together is the consumer's job (see
`bwk::account::Account`).

`HeaderStore::chain_snapshot` reads the validated chain under one lock: the tip
height, hash and median-time-past, plus the hash and parent median-time-past of
the confirmation heights asked for. `ChainSnapshot::context` turns a tx's
`Inclusion` into the `bwk_descriptor` `ChainContext` that timelock and coinbase
maturity are checked against. A median-time-past is `None` when the store lacks
one of its 11 blocks (below a sparse anchor); only near genesis is it taken over
fewer, as consensus does. The store reports
`Notification::ChainChanged` on every chain change, reorgs included: a snapshot
taken before it is stale.

**Scope:** Electrum protocol, script subscription, transaction history/fetch,
broadcasting, the scan stores, the validated header chain and the reconcile
pass. Does NOT parse transactions (use rust-bitcoin) or sign anything (use
bwk-sign).

## Usage

### Scanner

```rust
use bwk_electrum::{config::ScannerConfig, scanner::ElectrumScanner};

let mut config = ScannerConfig::new(
    descriptor,
    data_dir,
    ".bwk".to_string(),
    "my_account".to_string(),
    Network::Bitcoin,
    Some(PersistenceKind::Json),
);
config.set_electrum(Some("ssl://electrum.example.com".to_string()), Some(50002));

let mut scanner: ElectrumScanner = ElectrumScanner::try_new(config)?;
// The constructor starts nothing; the caller decides when to connect.
scanner.start();

for (outpoint, entry) in scanner.coins() {
    println!("{outpoint}: {}", entry.coin.txout.value);
}
```

The scan reports its connection as `Notification::Electrum(TxListenerNotif)`.
It sends `Stopped` once a `stop()` lands, and `Disconnected` when the connection
dropped. A dropped connection is not retried: `start()` opens a new one.

Use `ElectrumScanner::try_update_coin_label(OutPoint, String)` when the caller
needs to report write failures. An empty label deletes it. For direct label
edits, use `LabelStore::try_edit` or `try_remove`, then `try_persist`; a successful
edit alone does not mean it was saved. These methods return `PersistError`.
With RAM stores, a failed flush keeps the edited value or deletion in memory
and pending for retry through `try_persist`. The existing methods without the
`try_` prefix remain logging wrappers, not confirmation that a write succeeded.

Every listener connection (the scan's, and the header store's two) sends
`server.ping` every 20 seconds while idle, so a server does not drop it. A ping
that fails to send, or that gets no answer within 5 seconds, ends the connection
the same way as a drop: a write to a silently dead socket can still succeed for
many minutes. A connection waiting on requests is not pinged, and ends when
nothing comes back for 25 seconds.

### Async Listener (Recommended)

```rust
use bwk_electrum::{
    client::{Client, CoinRequest, CoinResponse},
    raw_client::CertificateCheck,
};

// Connect to server
let client = Client::new("ssl://electrum.example.com", 50002, CertificateCheck::Validate)?;

// Start listener thread, get channel pair
let (sender, receiver) = client.listen_txs::<CoinRequest, CoinResponse>();

// Subscribe to scripts
let scripts = vec![my_script_pubkey];
sender.send(CoinRequest::Subscribe(scripts))?;

// Handle responses
loop {
    match receiver.recv()? {
        CoinResponse::Status(statuses) => {
            for (spk, status) in statuses {
                println!("Script status changed: {:?}", status);
            }
        }
        CoinResponse::History(histories) => {
            for (spk, txs) in histories {
                println!("Found {} transactions", txs.len());
            }
        }
        CoinResponse::Txs(transactions) => {
            for tx in transactions {
                println!("Got tx: {}", tx.compute_txid());
            }
        }
        CoinResponse::TxMerkle { txid, height, .. } => {
            println!("Got the merkle branch of {} at {}", txid, height);
        }
        CoinResponse::Stopped => break,
        CoinResponse::Error(e) => eprintln!("Error: {}", e),
    }
}
```

`CertificateCheck::DangerAcceptInvalid` drops certificate verification
entirely: the chain of trust, the expiry and the hostname are all skipped, so
any party on the network path can impersonate the server. It is what a
self-signed or onion server needs, and it is unsafe against anything else.

### Sync Methods

```rust
let mut client = Client::new("127.0.0.1", 50001, CertificateCheck::Validate)?;

// Fetch transaction
let tx = client.get_tx(txid)?;

// Get UTXOs at script
let (coins, txs) = client.get_coins_at(&script)?;

// Broadcast transaction
client.broadcast(&signed_tx)?;
```

## Architecture

```
Consumer
    │
    ├──► mpsc::Sender<CoinRequest>
    │         │
    │         ▼
    │    listen_txs() thread
    │         │
    │         ▼
    │    RawClient (TCP or SSL)
    │         │
    │         ▼
    │    Electrum server
    │
    └──◄ mpsc::Receiver<CoinResponse>
```

## Request/Response Types

**Requests:**
- `CoinRequest::Subscribe(Vec<ScriptBuf>)`: Subscribe to script status changes
- `CoinRequest::History(Vec<ScriptBuf>)`: Get transaction history for scripts
- `CoinRequest::Txs(Vec<Txid>)`: Fetch raw transactions
- `CoinRequest::GetTxMerkle(Vec<ClaimAt>)`: Fetch, in one batch, the merkle
  branch proving each `txid` is in the block at its `height`
- `CoinRequest::Stop`: Stop the listener thread

**Responses:**
- `CoinResponse::Status(BTreeMap<ScriptBuf, Option<String>>)`: Script statuses
- `CoinResponse::History(BTreeMap<ScriptBuf, Vec<(Txid, Option<u64>)>>)`: Tx history
- `CoinResponse::Txs(Vec<Transaction>)`: Raw transactions
- `CoinResponse::TxMerkle { txid, height, branch, pos }`: The merkle branch and
  the position of `txid` in the block at `height`
- `CoinResponse::Stopped`: Listener stopped
- `CoinResponse::Error(CoinError)`: What went wrong, typed per failing step

## Server Handshake and Batch Limits

`Client::new` sends `server.version` (`bwk <crate version>`, protocol `1.4`)
as the first message of every connection, as the protocol asks, and fails if
the server refuses it.

Requests go out as JSON-RPC array batches, to a server that takes them. The
software name in the `server.version` reply picks the batch limit of the
server, from the table in `batch_limit.rs`:

```
+-----------------------+-----------------+-------------------------------+
| server.version        | limit           | how bwk writes a batch        |
+-----------------------+-----------------+-------------------------------+
| electrs-esplora ...   | 20 per array    | arrays of 20, back to back    |
| (Blockstream/electrs) |                 |                               |
| mempool-electrs ...   | 150 per array   | arrays of 150, back to back   |
| Fulcrum ...           | 345 in flight   | arrays of 345, each once the  |
|                       | (max_batch)     | previous one is answered      |
| ElectrumPersonalServer| no batch        | one request per line, 50 at a |
| ...                   |                 | time, each window once the    |
|                       |                 | previous one is answered      |
| anything else         | none known      | one array                     |
+-----------------------+-----------------+-------------------------------+
```

Fulcrum counts the unanswered elements of a client IP over all its
connections, so the 345 slots of an endpoint are one budget for every
connection the process opens to it (the scanner, the two of the header store,
those of other accounts): a connection writes its next array from the slots
the others leave free, and gives them back once that array is answered. While
other connections wait for a slot it takes only an even share of the free ones,
so a long queue does not hold the others off. A connection to such a server does
not resend a stalled array, as the copy would count against the cap a second
time.

Over its cap Fulcrum rejects the whole array with an error of null id and code
4 (`Batch limit exceeded`) and keeps the connection open. bwk then puts the
array back in front of its queue, halves the budget of the endpoint (the
operator may have set `max_batch` below 345, or other clients of the same IP
hold part of it) and writes it again in a smaller array after a backoff, so no
request is lost.

Electrum Personal Server takes no batch at all: an array, even of one request,
closes the connection. bwk writes it single requests instead, one per line,
back to back in windows of 50 (small enough that the write never waits on the
server, which answers each request as it reads it), and gathers the answers of
a window before they reach the consumer, as it would get the answer of an
array. EPS serves one connection at a time, so an account against it must turn
`header_scanner` off: the header store's connections would wait behind the
scanner's.

## Local Development

A self-signed server (regtest, a LAN host) needs the check turned off. Nothing
authenticates the peer while it is off, so keep it to servers you reach over a
path you trust:
```rust
let client = Client::new("ssl://127.0.0.1", 50002, CertificateCheck::DangerAcceptInvalid)?;
```

`ScannerConfig` carries the same policy for an `ElectrumScanner`, on the
`Endpoint` holding the server it was picked for. `ScannerConfig::new` starts it
at `CertificateCheck::Validate`, `ScannerConfig::set_certificate_check` moves
it, and `ScannerConfig::set_electrum` puts it back whenever the endpoint
changes, so reaching a self-signed server is a choice made per server.
