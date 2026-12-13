use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use bitcoin::{block::Header, constants::genesis_block, hashes::Hash, Block, BlockHash, Network};
use bwk_p2p::client::Client;
use crossbeam::channel::{self, Receiver, RecvTimeoutError, Sender};

use crate::{
    apply::apply_block,
    cache::Cache,
    db::{self, Db, Tip},
    delta::BlockDelta,
    store::Store,
};

// Blocks this deep are treated as final, so no undo data is kept.
const CONFIRMATIONS: u32 = 6;
// Bounds the work lost to a crash.
const SAFETY_FLUSH_INTERVAL: Duration = Duration::from_secs(30 * 60);
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);
// Mainnet blocks reach 4 MB.
const PEER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RETRIES: u32 = 10;
const RETRY_DELAY: Duration = Duration::from_secs(5);
const MIB: usize = 1024 * 1024;
// How often blocked threads look at the stop and abort flags.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("db: {0}")]
    Db(#[from] db::Error),
    #[error("p2p: {0}")]
    P2p(#[from] bwk_p2p::error::Error),
    #[error("peer timed out")]
    Timeout,
    #[error("peer reported an invalid height {0}")]
    PeerHeight(i32),
    #[error("peer has no headers after our tip")]
    NoHeaders,
    #[error("peer sent another block than {0}")]
    UnexpectedBlock(BlockHash),
    #[error("block {0} does not build on our tip: reorg deeper than {CONFIRMATIONS} blocks")]
    Reorg(BlockHash),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub peer: SocketAddr,
    pub network: Network,
    /// Write the cache once its estimated size passes this.
    pub cache_bytes: usize,
    /// Block fetching connections, each on its own thread.
    pub workers: usize,
    /// Most blocks fetched or being fetched but not applied yet.
    pub lookahead: usize,
}

#[derive(Debug, Clone, Copy)]
struct Job {
    height: u32,
    hash: BlockHash,
}

/// Applies every block from the db tip up to the peer tip minus
/// `CONFIRMATIONS`, and returns how many were written. The peer is trusted:
/// headers and blocks are only checked to link to our tip.
///
/// The main thread walks the headers and hands blocks out to `workers` fetch
/// threads, which turn them into deltas. An apply thread applies the deltas in
/// height order into a cache, and a flush thread writes full caches to the db
/// while apply goes on. Setting `stop` ends the run cleanly: in-flight blocks
/// are applied and written. On error, whatever is not written is dropped and
/// the db stays at its last written tip.
pub fn sync(config: &Config, path: &Path, stop: &AtomicBool) -> Result<u32, Error> {
    let store = Store::new(Db::open(path)?);
    let writer = Db::open(path)?;
    let tip = store
        .committed_tip()?
        .unwrap_or_else(|| genesis_tip(config.network));
    let abort = AtomicBool::new(false);
    let (job_tx, job_rx) = channel::unbounded::<Job>();
    let (delta_tx, delta_rx) = channel::unbounded::<(u32, BlockDelta)>();
    let (credit_tx, credit_rx) = channel::unbounded::<()>();

    thread::scope(|scope| {
        let abort = &abort;
        let workers: Vec<_> = (0..config.workers)
            .map(|_| {
                let jobs = job_rx.clone();
                let deltas = delta_tx.clone();
                scope.spawn(move || {
                    fail_fast(abort, fetch_blocks(config, path, jobs, deltas, abort))
                })
            })
            .collect();
        drop(delta_tx);
        let channels = ApplyChannels {
            deltas: delta_rx,
            credits: credit_tx,
            queue: job_rx,
        };
        let applier = scope.spawn(move || {
            fail_fast(
                abort,
                apply_blocks(config, store, writer, tip, channels, abort),
            )
        });
        let dispatched = fail_fast(abort, dispatch(config, tip, job_tx, credit_rx, stop, abort));

        let fetched: Result<Vec<()>, Error> = workers
            .into_iter()
            .map(|worker| worker.join().expect("fetch thread panicked"))
            .collect();
        let applied = applier.join().expect("apply thread panicked");
        dispatched?;
        fetched?;
        applied
    })
}

pub fn fail_fast<T, E>(abort: &AtomicBool, result: Result<T, E>) -> Result<T, E> {
    if result.is_err() {
        abort.store(true, Ordering::Relaxed);
    }
    result
}

// The genesis output is not spendable, so the scan starts on top of it.
fn genesis_tip(network: Network) -> Tip {
    Tip {
        height: 0,
        hash: genesis_block(network).block_hash(),
    }
}

pub fn connect(peer: SocketAddr, network: Network) -> Result<Client, Error> {
    Ok(Client::new(peer, network).timeout(PEER_TIMEOUT).connect()?)
}

/// Retries `f` on a fresh connection after each failure, up to `MAX_RETRIES`
/// times in a row.
pub fn with_retries<T>(
    peer: SocketAddr,
    network: Network,
    client: &mut Option<Client>,
    abort: &AtomicBool,
    mut f: impl FnMut(&mut Client) -> Result<T, Error>,
) -> Result<T, Error> {
    let mut failures = 0;
    loop {
        let result = match client.take() {
            Some(connected) => Ok(connected),
            None => connect(peer, network),
        }
        .and_then(|mut connected| {
            let value = f(&mut connected)?;
            *client = Some(connected);
            Ok(value)
        });
        match result {
            Ok(value) => return Ok(value),
            Err(e) if failures < MAX_RETRIES && !abort.load(Ordering::Relaxed) => {
                failures += 1;
                log::warn!("{e}, reconnecting ({failures}/{MAX_RETRIES})");
                thread::sleep(RETRY_DELAY * failures);
            }
            Err(e) => return Err(e),
        }
    }
}

/// Walks the headers from `tip` and queues their blocks, keeping at most
/// `lookahead` of them not applied yet.
fn dispatch(
    config: &Config,
    mut tip: Tip,
    jobs: Sender<Job>,
    credits: Receiver<()>,
    stop: &AtomicBool,
    abort: &AtomicBool,
) -> Result<(), Error> {
    let mut client = None;
    let peer_height = with_retries(config.peer, config.network, &mut client, abort, |client| {
        Ok(client
            .peer_height()
            .ok_or(bwk_p2p::error::Error::NotConnected)?)
    })?;
    let target = u32::try_from(peer_height)
        .map_err(|_| Error::PeerHeight(peer_height))?
        .saturating_sub(CONFIRMATIONS);
    log::info!(
        "peer at height {peer_height}, syncing from {} to {target}",
        tip.height
    );

    let mut credit = config.lookahead;
    while tip.height < target {
        let headers = with_retries(config.peer, config.network, &mut client, abort, |client| {
            fetch_headers(client, tip.hash)
        })?;
        for header in headers.iter().take((target - tip.height) as usize) {
            if stop.load(Ordering::Relaxed) || abort.load(Ordering::Relaxed) {
                return Ok(());
            }
            if header.prev_blockhash != tip.hash {
                return Err(Error::Reorg(header.block_hash()));
            }
            while credit == 0 {
                match credits.recv_timeout(POLL_INTERVAL) {
                    Ok(()) => credit += 1,
                    Err(RecvTimeoutError::Timeout) => {
                        if stop.load(Ordering::Relaxed) || abort.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                    }
                    // The apply thread is gone: it reports why.
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                }
            }
            tip = Tip {
                height: tip.height + 1,
                hash: header.block_hash(),
            };
            let job = Job {
                height: tip.height,
                hash: tip.hash,
            };
            if jobs.send(job).is_err() {
                return Ok(());
            }
            credit -= 1;
        }
    }
    Ok(())
}

pub fn fetch_headers(client: &mut Client, tip: BlockHash) -> Result<Vec<Header>, Error> {
    let headers = client
        .get_headers(vec![tip], BlockHash::all_zeros())?
        .ok_or(Error::Timeout)?;
    if headers.is_empty() {
        return Err(Error::NoHeaders);
    }
    Ok(headers)
}

/// A fetch thread: turns queued blocks into deltas on its own peer
/// connection, and prefetches their disk rows on its own db connection.
fn fetch_blocks(
    config: &Config,
    path: &Path,
    jobs: Receiver<Job>,
    deltas: Sender<(u32, BlockDelta)>,
    abort: &AtomicBool,
) -> Result<(), Error> {
    let reader = Db::open_read_only(path)?;
    let mut client = None;
    for job in jobs {
        if abort.load(Ordering::Relaxed) {
            return Ok(());
        }
        let block = with_retries(config.peer, config.network, &mut client, abort, |client| {
            fetch_block(client, job.hash)
        })?;
        let mut delta = BlockDelta::from_block(&block);
        delta.prefetch(&reader)?;
        if deltas.send((job.height, delta)).is_err() {
            return Ok(());
        }
    }
    Ok(())
}

pub fn fetch_block(client: &mut Client, hash: BlockHash) -> Result<Block, Error> {
    match client.get_block(hash)? {
        Some(block) if block.block_hash() == hash => Ok(block),
        Some(_) => Err(Error::UnexpectedBlock(hash)),
        None => Err(Error::Timeout),
    }
}

/// Hands deltas out in height order, whatever order they arrive in.
#[derive(Debug)]
pub struct Reorder {
    next: u32,
    pending: BTreeMap<u32, BlockDelta>,
}

impl Reorder {
    pub fn new(next: u32) -> Self {
        Self {
            next,
            pending: BTreeMap::new(),
        }
    }

    pub fn push(&mut self, height: u32, delta: BlockDelta) {
        self.pending.insert(height, delta);
    }

    pub fn pop(&mut self) -> Option<(u32, BlockDelta)> {
        let delta = self.pending.remove(&self.next)?;
        self.next += 1;
        Some((self.next - 1, delta))
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

/// Counts what apply did since the last progress line.
struct Progress {
    since: Instant,
    blocks: u64,
    txs: u64,
}

impl Progress {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            blocks: 0,
            txs: 0,
        }
    }
}

struct ApplyChannels {
    deltas: Receiver<(u32, BlockDelta)>,
    /// One credit back to dispatch per applied block.
    credits: Sender<()>,
    /// The job queue, only to log its depth.
    queue: Receiver<Job>,
}

/// The apply thread: applies deltas in height order into the store and hands
/// full caches to a flush thread. Returns the number of blocks written.
fn apply_blocks(
    config: &Config,
    mut store: Store,
    writer: Db,
    tip: Tip,
    channels: ApplyChannels,
    abort: &AtomicBool,
) -> Result<u32, Error> {
    let ApplyChannels {
        deltas,
        credits,
        queue,
    } = channels;
    let (frozen_tx, frozen_rx) = channel::bounded::<Arc<Cache>>(1);
    let (written_tx, written_rx) = channel::bounded::<Result<(), db::Error>>(1);
    thread::scope(|scope| {
        scope.spawn(move || write_caches(writer, frozen_rx, written_tx));
        let mut flusher = Flusher {
            frozen: frozen_tx,
            written: written_rx,
            flushing: None,
            pending: 0,
            written_blocks: 0,
            last_freeze: Instant::now(),
            height: tip.height,
            lookahead: u32::try_from(config.lookahead).unwrap_or(u32::MAX),
        };
        let mut reorder = Reorder::new(tip.height + 1);
        let mut progress = Progress::new();
        loop {
            if abort.load(Ordering::Relaxed) {
                break;
            }
            match deltas.recv_timeout(POLL_INTERVAL) {
                Ok((height, delta)) => reorder.push(height, delta),
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => break,
            }
            while let Some((height, delta)) = reorder.pop() {
                progress.txs += delta.tx_count() as u64;
                apply_block(&mut store, delta, height)?;
                store.forget_written(height);
                let _ = credits.send(());
                flusher.height = height;
                flusher.pending += 1;
                progress.blocks += 1;
                flusher.collect(&mut store, false)?;
                if store.cache_bytes() >= config.cache_bytes
                    || flusher.last_freeze.elapsed() >= SAFETY_FLUSH_INTERVAL
                {
                    flusher.flush(&mut store)?;
                }
                if progress.since.elapsed() >= PROGRESS_INTERVAL {
                    let seconds = progress.since.elapsed().as_secs_f64();
                    log::info!(
                        "height {height}, {:.1} blocks/s, {:.0} tx/s, {} queued, {} fetched not applied, cache {} MB{}",
                        progress.blocks as f64 / seconds,
                        progress.txs as f64 / seconds,
                        queue.len(),
                        reorder.len() + deltas.len(),
                        store.cache_bytes() / MIB,
                        if flusher.flushing.is_some() { ", writing" } else { "" },
                    );
                    progress = Progress::new();
                }
            }
        }
        if abort.load(Ordering::Relaxed) {
            store.discard();
            return Ok(flusher.written_blocks);
        }
        flusher.flush(&mut store)?;
        flusher.collect(&mut store, true)?;
        Ok(flusher.written_blocks)
    })
}

/// The apply side of the flush thread: at most one cache is being written.
struct Flusher {
    frozen: Sender<Arc<Cache>>,
    written: Receiver<Result<(), db::Error>>,
    /// Blocks in the cache being written.
    flushing: Option<u32>,
    /// Blocks in the fresh cache.
    pending: u32,
    written_blocks: u32,
    last_freeze: Instant,
    /// The last applied height.
    height: u32,
    /// Blocks dispatched ahead of apply at most.
    lookahead: u32,
}

impl Flusher {
    /// Releases the frozen cache once written; with `wait`, blocks until then.
    fn collect(&mut self, store: &mut Store, wait: bool) -> Result<(), Error> {
        let Some(blocks) = self.flushing else {
            return Ok(());
        };
        let result = if wait {
            Some(
                self.written
                    .recv()
                    .expect("the flush thread answers every cache"),
            )
        } else {
            self.written.try_recv().ok()
        };
        if let Some(result) = result {
            result?;
            // Every block a worker may have prefetched before this write is
            // within the lookahead of the current height.
            store.release(self.height.saturating_add(self.lookahead));
            self.written_blocks += blocks;
            self.flushing = None;
        }
        Ok(())
    }

    /// Hands the fresh cache to the flush thread, first waiting for the
    /// previous one.
    fn flush(&mut self, store: &mut Store) -> Result<(), Error> {
        if self.pending == 0 {
            return Ok(());
        }
        if self.flushing.is_some() {
            log::info!("apply waits for the previous write");
            self.collect(store, true)?;
        }
        self.frozen
            .send(store.freeze())
            .expect("the flush thread outlives the apply loop");
        self.flushing = Some(self.pending);
        self.pending = 0;
        self.last_freeze = Instant::now();
        Ok(())
    }
}

/// The flush thread: writes each frozen cache to the db in turn.
fn write_caches(
    mut writer: Db,
    frozen: Receiver<Arc<Cache>>,
    written: Sender<Result<(), db::Error>>,
) {
    for cache in frozen {
        let result = writer.write(&cache).map(|_| ());
        drop(cache);
        if written.send(result).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        apply::apply_block,
        delta::BlockDelta,
        sync::Reorder,
        test_utils::{scenario, Harness},
    };

    #[test]
    fn reorder_hands_out_in_height_order() {
        let deltas: Vec<BlockDelta> = scenario().iter().map(BlockDelta::from_block).collect();
        let mut reorder = Reorder::new(1);
        reorder.push(3, deltas[2].clone());
        assert_eq!(reorder.pop(), None);
        reorder.push(1, deltas[0].clone());
        assert_eq!(reorder.pop(), Some((1, deltas[0].clone())));
        assert_eq!(reorder.pop(), None);
        reorder.push(2, deltas[1].clone());
        assert_eq!(reorder.pop(), Some((2, deltas[1].clone())));
        assert_eq!(reorder.pop(), Some((3, deltas[2].clone())));
        assert_eq!(reorder.pop(), None);
        assert!(reorder.is_empty());
    }

    #[test]
    fn out_of_order_deltas_apply_in_order() {
        let blocks = scenario();
        let mut sequential = Harness::new();
        for (height, block) in (1..).zip(&blocks) {
            sequential.apply(height, block);
        }
        sequential.flush();

        let mut h = Harness::new();
        let mut reorder = Reorder::new(1);
        let numbered: Vec<(u32, _)> = (1..).zip(&blocks).collect();
        for (height, block) in numbered.into_iter().rev() {
            reorder.push(height, BlockDelta::from_block(block));
        }
        assert_eq!(reorder.len(), blocks.len());
        while let Some((height, delta)) = reorder.pop() {
            apply_block(&mut h.store, delta, height).unwrap();
        }
        h.flush();
        assert_eq!(h.writer.rows(), sequential.writer.rows());
    }
}
