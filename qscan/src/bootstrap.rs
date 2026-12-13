use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    thread,
    time::{Duration, Instant},
};

use bitcoin::{
    block::Header,
    consensus::{deserialize, deserialize_partial, encode},
    constants::genesis_block,
    Block, BlockHash, Network, OutPoint,
};
use crossbeam::channel::{self, Receiver, RecvTimeoutError};

use crate::{
    blocks::{self, BlockFiles},
    db::{self, by_script_key, outpoint_key, ByScriptKey, Coin, Db, Loader, Tip},
    revealed::{self, KEY_SIZE},
    runs::{self, RunFile, RunWriter},
    script::{self, OutputType, ScriptKey},
    snapshot::{self, Snapshot, SnapshotCoin},
    sync,
};

const BY_SCRIPT_SIZE: usize = size_of::<ByScriptKey>();
// What each run writer sorts in memory before writing it out.
const RUN_BYTES: usize = 64 * 1024 * 1024;
// Blocks queued per worker when they come from the peer.
const QUEUE_PER_WORKER: usize = 4;
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
const GIB: f64 = (1u64 << 30) as f64;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("db: {0}")]
    Db(#[from] db::Error),
    #[error("{0}")]
    Sync(#[from] sync::Error),
    #[error("snapshot: {0}")]
    Snapshot(#[from] snapshot::Error),
    #[error("block files: {0}")]
    Blocks(#[from] blocks::Error),
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("block: {0}")]
    Decode(#[from] encode::Error),
    #[error("db already has a tip at height {0}")]
    NotEmpty(u32),
    #[error("snapshot block {0} is not in the peer's chain")]
    BaseNotFound(BlockHash),
    #[error("peer header {0} does not link to the previous one")]
    Unlinked(BlockHash),
    #[error("block {0} at height {1} is not in the block files")]
    MissingBlock(BlockHash, u32),
    #[error("snapshot coin {0} is above the snapshot block")]
    CoinHeight(OutPoint),
}

/// Where the scan reads the blocks from.
#[derive(Debug, Clone)]
pub enum Source {
    /// The `blocks` directory of a bitcoind data directory.
    BlockFiles(PathBuf),
    Peer,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Serves the headers, and the blocks with `Source::Peer`.
    pub peer: SocketAddr,
    pub network: Network,
    pub source: Source,
    pub workers: usize,
    /// Directory for the temporary run files.
    pub tmp: PathBuf,
}

/// Builds the db at the block of a `dumptxoutset` snapshot, from the snapshot
/// and every block up to it, and returns that tip. `sync` goes on from there.
///
/// The blocks are scanned in no particular order, so a spend can be seen
/// before the coin it spends. The scan therefore never decides whether a coin
/// is spent: the unspent coins are exactly the snapshot's. The scan only
/// collects the keys that spends and outputs reveal, a set union that comes
/// out the same in any order. A snapshot coin is then exposed if its output
/// shows its key, or if any block up to the snapshot revealed that key.
pub fn bootstrap(config: &Config, snapshot: &Path, db_path: &Path) -> Result<Tip, Error> {
    let mut db = Db::open(db_path)?;
    if let Some(tip) = db.tip()? {
        return Err(Error::NotEmpty(tip.height));
    }
    let base = Snapshot::open(snapshot, config.network)?.base;

    let start = Instant::now();
    let chain = fetch_chain(config, base)?;
    let tip = chain.tip();
    log::info!(
        "headers up to the snapshot at height {} in {:.1?}",
        tip.height,
        start.elapsed()
    );

    let start = Instant::now();
    let keys = HiddenKeys::collect(snapshot, config.network)?;
    log::info!(
        "{} distinct keys of hidden coins in {:.1?}",
        keys.keys.len(),
        start.elapsed()
    );

    let start = Instant::now();
    let candidates = scan(config, &chain, &keys)?;
    log::info!("scanned the blocks in {:.1?}", start.elapsed());

    let start = Instant::now();
    let mut loader = db.loader();
    let loaded = load_coins(&mut loader, config, snapshot, &chain, &keys)?;
    log::info!("wrote {loaded:?} in {:.1?}", start.elapsed());
    drop(keys);

    let start = Instant::now();
    let path = revealed::path(db_path);
    let count = revealed::write(&candidates, &path, config.workers)?;
    drop(candidates);
    log::info!(
        "wrote {count} revealed keys to {} in {:.1?}",
        path.display(),
        start.elapsed()
    );

    loader.finish(&tip)?;
    Ok(tip)
}

/// The main chain from genesis up to the snapshot block, by height.
struct Chain {
    hashes: Vec<BlockHash>,
    times: Vec<u32>,
}

impl Chain {
    fn tip(&self) -> Tip {
        let height = self.hashes.len() - 1;
        Tip {
            height: height as u32,
            hash: self.hashes[height],
        }
    }
}

fn fetch_chain(config: &Config, base: BlockHash) -> Result<Chain, Error> {
    let genesis = genesis_block(config.network);
    let mut chain = Chain {
        hashes: vec![genesis.block_hash()],
        times: vec![genesis.header.time],
    };
    let abort = AtomicBool::new(false);
    let mut client = None;
    let mut last = genesis.block_hash();
    while last != base {
        let headers =
            match sync::with_retries(config.peer, config.network, &mut client, &abort, |client| {
                sync::fetch_headers(client, last)
            }) {
                Err(sync::Error::NoHeaders) => return Err(Error::BaseNotFound(base)),
                headers => headers?,
            };
        for header in headers {
            if header.prev_blockhash != last {
                return Err(Error::Unlinked(header.block_hash()));
            }
            last = header.block_hash();
            chain.hashes.push(last);
            chain.times.push(header.time);
            if last == base {
                break;
            }
        }
    }
    Ok(chain)
}

/// Spendable coins only, with their type and key.
fn classify(coin: &SnapshotCoin) -> Option<(OutputType, ScriptKey)> {
    let spk = &coin.txout.script_pubkey;
    (!script::is_unspendable(spk)).then(|| (OutputType::of(spk), script::script_key(spk)))
}

/// Bits set from any thread.
struct Bits(Vec<AtomicU64>);

impl Bits {
    fn new(len: usize) -> Self {
        Self((0..len.div_ceil(64)).map(|_| AtomicU64::new(0)).collect())
    }

    /// Sets bit `index` and returns whether it was set already.
    fn set(&self, index: usize) -> bool {
        let bit = 1 << (index % 64);
        self.0[index / 64].fetch_or(bit, Ordering::Relaxed) & bit != 0
    }

    fn get(&self, index: usize) -> bool {
        self.0[index / 64].load(Ordering::Relaxed) & (1 << (index % 64)) != 0
    }
}

/// The sorted keys of the snapshot coins whose output hides their key, and
/// which of them a block revealed.
struct HiddenKeys {
    keys: Vec<ScriptKey>,
    revealed: Bits,
}

impl HiddenKeys {
    fn collect(snapshot: &Path, network: Network) -> Result<Self, Error> {
        let mut keys = Vec::new();
        for coin in Snapshot::open(snapshot, network)? {
            match classify(&coin?) {
                Some((output_type, key)) if !output_type.is_key_exposed() => keys.push(key),
                _ => {}
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let revealed = Bits::new(keys.len());
        Ok(Self { keys, revealed })
    }

    fn mark(&self, key: &ScriptKey) {
        if let Ok(index) = self.keys.binary_search(key) {
            self.revealed.set(index);
        }
    }

    fn is_revealed(&self, key: &ScriptKey) -> bool {
        self.keys
            .binary_search(key)
            .is_ok_and(|index| self.revealed.get(index))
    }
}

#[derive(Default)]
struct Progress {
    blocks: AtomicU64,
    txs: AtomicU64,
    bytes: AtomicU64,
}

/// What every scan worker shares.
struct Scan<'a> {
    keys: &'a HiddenKeys,
    progress: &'a Progress,
    abort: &'a AtomicBool,
}

impl Scan<'_> {
    /// Marks every key the block reveals and writes it to `run`.
    fn block(&self, block: &Block, run: &mut RunWriter<KEY_SIZE>) -> io::Result<()> {
        for tx in &block.txdata {
            if !tx.is_coinbase() {
                for txin in &tx.input {
                    for key in script::spend_keys(txin) {
                        self.reveal(key, run)?;
                    }
                }
            }
            for txout in &tx.output {
                if !script::is_unspendable(&txout.script_pubkey) {
                    for key in script::shown_keys(&txout.script_pubkey) {
                        self.reveal(key, run)?;
                    }
                }
            }
        }
        self.progress.blocks.fetch_add(1, Ordering::Relaxed);
        self.progress
            .txs
            .fetch_add(block.txdata.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn reveal(&self, key: ScriptKey, run: &mut RunWriter<KEY_SIZE>) -> io::Result<()> {
        self.keys.mark(&key);
        run.push(key)
    }
}

/// Blocks 1 to the snapshot height from bitcoind's block files, which hold
/// them in arrival order along with stale ones.
struct FileSource {
    files: BlockFiles,
    next: AtomicUsize,
    heights: HashMap<BlockHash, u32>,
    seen: Bits,
}

impl FileSource {
    fn new(dir: &Path, network: Network, chain: &Chain) -> Result<Self, Error> {
        let heights = (1..)
            .zip(&chain.hashes[1..])
            .map(|(height, hash)| (*hash, height))
            .collect();
        Ok(Self {
            files: BlockFiles::open(dir, network)?,
            next: AtomicUsize::new(0),
            heights,
            seen: Bits::new(chain.hashes.len()),
        })
    }

    /// Takes whole files until none is left.
    fn scan(&self, scan: &Scan, run: &mut RunWriter<KEY_SIZE>) -> Result<(), Error> {
        let mut bytes = Vec::new();
        while let Some(path) = self
            .files
            .files
            .get(self.next.fetch_add(1, Ordering::Relaxed))
        {
            let mut reader = self.files.reader(path)?;
            let mut offset = 0;
            while reader.next_block(&mut bytes)? {
                if scan.abort.load(Ordering::Relaxed) {
                    return Ok(());
                }
                scan.progress
                    .bytes
                    .fetch_add(reader.offset() - offset, Ordering::Relaxed);
                offset = reader.offset();
                let (header, _): (Header, usize) = deserialize_partial(&bytes)?;
                let Some(&height) = self.heights.get(&header.block_hash()) else {
                    continue;
                };
                if !self.seen.set(height as usize) {
                    scan.block(&deserialize(&bytes)?, run)?;
                }
            }
        }
        Ok(())
    }

    fn check_complete(&self, chain: &Chain) -> Result<(), Error> {
        match (1..chain.hashes.len()).find(|height| !self.seen.get(*height)) {
            Some(height) => Err(Error::MissingBlock(chain.hashes[height], height as u32)),
            None => Ok(()),
        }
    }
}

/// Takes blocks from the peer until the queue closes.
fn scan_peer(
    config: &Config,
    jobs: &Receiver<BlockHash>,
    scan: &Scan,
    run: &mut RunWriter<KEY_SIZE>,
) -> Result<(), Error> {
    let mut client = None;
    for hash in jobs {
        if scan.abort.load(Ordering::Relaxed) {
            return Ok(());
        }
        let block = sync::with_retries(
            config.peer,
            config.network,
            &mut client,
            scan.abort,
            |client| sync::fetch_block(client, hash),
        )?;
        scan.progress
            .bytes
            .fetch_add(block.total_size() as u64, Ordering::Relaxed);
        scan.block(&block, run)?;
    }
    Ok(())
}

/// Scans every block up to the snapshot on `workers` threads, marking the
/// hidden keys revealed, and returns the run files of every key found.
fn scan(
    config: &Config,
    chain: &Chain,
    keys: &HiddenKeys,
) -> Result<Vec<RunFile<KEY_SIZE>>, Error> {
    let files = match &config.source {
        Source::BlockFiles(dir) => Some(FileSource::new(dir, config.network, chain)?),
        Source::Peer => None,
    };
    let (job_tx, job_rx) = channel::bounded(config.workers * QUEUE_PER_WORKER);
    let (done_tx, done_rx) = channel::unbounded::<()>();
    let abort = AtomicBool::new(false);
    let progress = Progress::default();
    let scan = Scan {
        keys,
        progress: &progress,
        abort: &abort,
    };

    let runs = thread::scope(|scope| {
        if files.is_none() {
            let abort = &abort;
            scope.spawn(move || {
                for hash in &chain.hashes[1..] {
                    if abort.load(Ordering::Relaxed) || job_tx.send(*hash).is_err() {
                        return;
                    }
                }
            });
        }
        let workers: Vec<_> = (0..config.workers)
            .map(|worker| {
                let (files, jobs, scan, done) = (&files, job_rx.clone(), &scan, done_tx.clone());
                scope.spawn(move || {
                    let _done = done;
                    let path = config.tmp.join(format!("qscan-candidates-{worker}.run"));
                    let result = RunWriter::create(&path, RUN_BYTES / KEY_SIZE)
                        .map_err(Error::from)
                        .and_then(|mut run| {
                            match files {
                                Some(files) => files.scan(scan, &mut run)?,
                                None => scan_peer(config, &jobs, scan, &mut run)?,
                            }
                            Ok(run.finish()?)
                        });
                    sync::fail_fast(scan.abort, result)
                })
            })
            .collect();
        drop((job_rx, done_tx));
        log_progress(&progress, &done_rx, chain);
        workers
            .into_iter()
            .map(|worker| worker.join().expect("scan worker panicked"))
            .collect::<Result<Vec<_>, Error>>()
    })?;
    if let Some(files) = &files {
        files.check_complete(chain)?;
    }
    Ok(runs)
}

/// Logs the scan rates until every worker is done.
fn log_progress(progress: &Progress, done: &Receiver<()>, chain: &Chain) {
    let total = chain.hashes.len() - 1;
    let (mut blocks, mut txs, mut bytes) = (0, 0, 0);
    let mut since = Instant::now();
    while let Err(RecvTimeoutError::Timeout) = done.recv_timeout(PROGRESS_INTERVAL) {
        let seconds = since.elapsed().as_secs_f64();
        let now = (
            progress.blocks.load(Ordering::Relaxed),
            progress.txs.load(Ordering::Relaxed),
            progress.bytes.load(Ordering::Relaxed),
        );
        log::info!(
            "{}/{total} blocks, {:.0} blocks/s, {:.0} tx/s, {:.2} GB/s",
            now.0,
            (now.0 - blocks) as f64 / seconds,
            (now.1 - txs) as f64 / seconds,
            (now.2 - bytes) as f64 / GIB / seconds,
        );
        (blocks, txs, bytes) = now;
        since = Instant::now();
    }
}

#[derive(Debug, Default)]
struct Loaded {
    exposed: u64,
    hidden: u64,
}

/// Writes each snapshot coin as exposed or hidden, then the `by_script` rows
/// of the hidden ones in key order.
fn load_coins(
    loader: &mut Loader,
    config: &Config,
    snapshot: &Path,
    chain: &Chain,
    keys: &HiddenKeys,
) -> Result<Loaded, Error> {
    let path = config.tmp.join("qscan-by-script.run");
    let mut by_script = RunWriter::create(&path, RUN_BYTES / BY_SCRIPT_SIZE)?;
    let mut loaded = Loaded::default();
    for coin in Snapshot::open(snapshot, config.network)? {
        let coin = coin?;
        let Some((output_type, key)) = classify(&coin) else {
            continue;
        };
        let time = *chain
            .times
            .get(coin.height as usize)
            .ok_or(Error::CoinHeight(coin.outpoint))?;
        let outpoint = outpoint_key(&coin.outpoint);
        let value = Coin {
            amount: coin.txout.value,
            output_type,
            time,
        };
        if output_type.is_key_exposed() || keys.is_revealed(&key) {
            loader.put_exposed(&outpoint, &value)?;
            loaded.exposed += 1;
        } else {
            loader.put_hidden(&outpoint, &key, &value)?;
            by_script.push(by_script_key(&key, &outpoint))?;
            loaded.hidden += 1;
        }
    }
    let runs = [by_script.finish()?];
    runs::merge(&runs, &[0; BY_SCRIPT_SIZE], None, |row| {
        Ok::<_, Error>(loader.put_by_script(row)?)
    })?;
    Ok(loaded)
}
