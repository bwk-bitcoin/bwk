# bwk-qscan

**Experimental. API and on-disk format will break.**

Tracks the mainnet coins that could be stolen if secp256k1 discrete logs became
cheap to solve: the unspent outputs whose public key is already visible on chain.

A coin is exposed when:

- its output shows the key: P2PK, P2TR (output key) or bare multisig;
- or its script was spent from before, so the spend revealed the key. P2PKH and
  P2WPKH paying the same key count as one script.

Receiving several times on an address that never spent exposes nothing.

## Usage

```
qscan sync --peer <addr:port> --db <path> [--cache-mb <n>] [--workers <n>] [--lookahead <n>]
qscan report --db <path>
qscan dump --db <path>
```

- `sync` fetches blocks over P2P from the peer and applies them up to the peer
  tip minus 6 blocks, so reorgs need no undo data. The peer is trusted: blocks
  are not validated.
- `report` prints the scanned height, the exposed coin count and their total,
  overall and per output type.
- `dump` prints one `txid:vout amount_sat type block_time` line per exposed
  coin.

A full mainnet sync moves every block, so run it next to the node
(`--peer 127.0.0.1:8333`). The state takes a few tens of GB.

## Sync pipeline

```
headers (main thread) -> fetch workers -> apply thread -> flush thread
  height, hash jobs      block deltas      cache           SQLite
```

- The main thread walks the headers and queues one job per block, keeping at
  most `--lookahead` blocks (default 256) queued, fetched or being fetched but
  not applied.
- `--workers` threads (default: the core count) each hold a connection to the
  peer and a read-only connection to the db (16 MB page cache). A worker
  fetches a block and turns it into a delta: txids, output types, script keys,
  the keys inputs and outputs show. It then reads from the db the rows apply
  will need: the spent coins, whether the touched keys are revealed, and the
  hidden coins of the keys the block may reveal. A failed fetch reconnects with
  a growing delay and retries the block, up to 10 times in a row.
- Every db connection maps the db file (`mmap_size`), and SQLite's memory
  statistics are off: they take a process-wide mutex on every allocation.
- The apply thread applies deltas in height order into an in-memory cache. Reads
  go through the cache, then the cache being written, then the caches written
  since the delta was prefetched, then the prefetched rows, and only then the
  db. A coin created and spent between two writes never reaches the disk.
- Once the cache passes `--cache-mb` (default 2048), or 30 minutes after the
  last write, it is handed to the flush thread, which writes it sorted in one
  transaction with the new tip and truncates the WAL. Apply goes on in a new
  cache, and only waits when a second cache fills up before the first is
  written.
- Ctrl-C stops queuing blocks, applies the ones in flight and writes the cache.
  A crash or an error loses what was not written: the next run resumes from the
  last written tip.

Every 30 seconds the apply thread logs the height, blocks/s and tx/s over the
last interval, the queued jobs, the blocks fetched but not applied and the cache
size. Each write logs its rows per table and timings.

## State

One SQLite file used as a KV store:

```
+-----------+-----------------------+-----------------------+
| table     | key                   | value                 |
+-----------+-----------------------+-----------------------+
| exposed   | outpoint              | coin                  |
| hidden    | outpoint              | script key + coin     |
| by_script | script key + outpoint | empty                 |
| revealed  | script key            | empty                 |
| meta      | "tip"                 | height + block hash   |
+-----------+-----------------------+-----------------------+
```

A coin is its amount, output type and block time (header `time`), so it keeps
them when a reveal moves it from `hidden` to `exposed`.

Every unspent spendable output is in exactly one of `exposed` and `hidden`. The
script key is the pubkey hash for P2PKH and P2WPKH, and the first 20 bytes of the
script sha256 otherwise.

A spend of a P2SH or P2WSH script with no key (hashlock only) still marks the
script revealed. This only over-reports, and is rare.
