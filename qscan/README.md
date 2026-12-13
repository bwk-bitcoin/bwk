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
qscan bootstrap --snapshot <file> --peer <addr:port> --db <path> [--blocks-dir <datadir/blocks>] [--workers <n>] [--tmp <dir>]
qscan sync --peer <addr:port> --db <path> [--cache-mb <n>] [--workers <n>] [--lookahead <n>]
qscan report --db <path>
qscan dump --db <path>
```

- `bootstrap` builds a fresh db at the block of a UTXO snapshot, much faster
  than a `sync` from genesis. See below.
- `sync` fetches blocks over P2P from the peer and applies them up to the peer
  tip minus 6 blocks, so reorgs need no undo data. The peer is trusted: blocks
  are not validated.
- `report` prints the scanned height, the exposed coin count and their total,
  overall and per output type.
- `dump` prints one `txid:vout amount_sat type block_time` line per exposed
  coin.

A full mainnet sync moves every block, so run it next to the node
(`--peer 127.0.0.1:8333`). The state takes a few tens of GB.

## Bootstrap

```
bitcoin-cli dumptxoutset <file> rollback '{"rollback": <tip - 6>}'
qscan bootstrap --snapshot <file> --peer 127.0.0.1:8333 --db <path> --blocks-dir <datadir>/blocks
qscan sync --peer 127.0.0.1:8333 --db <path>
```

At a given block a coin is exposed when it is unspent, and its output shows its
key or a spend in any earlier block revealed that key. Whether the reveal came
before or after the coin was created makes no difference. So:

- The unspent coins are the snapshot's (Bitcoin Core v28 and later format).
  The bootstrap never decides from the blocks whether a coin is spent: it reads
  the blocks in no particular order, so it can see a spend before the coin it
  spends.
- The revealed keys are a set: collecting them from the blocks in any order on
  many threads gives the same result.

The steps:

1. Fetch the headers up to the snapshot block from `--peer`, for the main chain
   hashes and the block times.
2. Read the snapshot once and keep the sorted, distinct keys of the coins whose
   output hides the key.
3. `--workers` threads scan every block up to the snapshot, from bitcoind's
   block files with `--blocks-dir`, or from `--peer` otherwise. Block files
   hold blocks in arrival order, stale ones included: only main chain blocks
   count, and every one of them must be found. A spend reveals the keys of its
   public key pushes, its last scriptSig push read as a P2SH redeem script and
   its last witness item read as a P2WSH witness script. A wrong reading is a
   key no coin pays to. Each key found marks the snapshot key it matches and
   goes to the worker's run file, sorted in 64 MB runs, under `--tmp` (default:
   the db directory).
4. Read the snapshot again and write each coin to `exposed` if its output shows
   its key or its key was marked, to `hidden` and `by_script` otherwise.
5. Merge the run files into `<db>-revealed.bin`, the sorted distinct keys
   revealed up to the snapshot, for `sync` to go on from there.
6. Write the tip last, so a bootstrap cut short leaves a db with no tip.

It refuses a db that already has a tip. Spends of non-standard and unknown
witness scripts reveal nothing to the bootstrap; there are almost none.

The scan logs blocks/s, tx/s and GB/s read every 30 seconds, and each step logs
its duration.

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

A bootstrapped db also has `<db>-revealed.bin`: the sorted keys revealed up to
the bootstrap block, mapped in memory and searched in place. `revealed` then
only holds the keys revealed after it, and a key is revealed if it is in either.

A coin is its amount, output type and block time (header `time`), so it keeps
them when a reveal moves it from `hidden` to `exposed`.

Every unspent spendable output is in exactly one of `exposed` and `hidden`. The
script key is the pubkey hash for P2PKH and P2WPKH, and the first 20 bytes of the
script sha256 otherwise.

A spend of a P2SH or P2WSH script with no key (hashlock only) still marks the
script revealed. This only over-reports, and is rare.
